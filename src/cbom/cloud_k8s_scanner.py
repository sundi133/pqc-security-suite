import base64
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from src.cbom.ast_scanner import CryptoFinding


def scan_aws_kms(region: str = "us-east-1") -> list[CryptoFinding]:
    import boto3
    kms = boto3.client("kms", region_name=region)
    findings: list[CryptoFinding] = []
    for page in kms.get_paginator("list_keys").paginate():
        for k in page.get("Keys", []):
            meta = kms.describe_key(KeyId=k["KeyId"])["KeyMetadata"]
            spec = meta.get("KeySpec", "UNKNOWN")
            arn = meta["Arn"]
            if spec.startswith(("RSA_", "ECC_")):
                findings.append(
                    CryptoFinding(
                        source="aws_kms",
                        location=arn,
                        algorithm=spec,
                        primitive="signature" if meta.get("KeyUsage") == "SIGN_VERIFY" else "pke",
                        nist_quantum_level=0,
                        exposure="data_at_rest",
                        data_ttl_years=15,
                        remediation_hint="Rotate to AWS KMS ML_DSA_65 (signing) or ML_KEM_768 (KEM)",
                    )
                )
            elif spec.startswith(("ML_DSA", "ML_KEM", "SYMMETRIC_DEFAULT")):
                from src.cbom.semantic import _pq_level
                lvl = 5 if spec == "SYMMETRIC_DEFAULT" else _pq_level(spec)
                findings.append(
                    CryptoFinding(
                        source="aws_kms",
                        location=arn,
                        algorithm=spec,
                        primitive="kem" if "KEM" in spec else ("signature" if "DSA" in spec else "ae"),
                        nist_quantum_level=lvl,
                        exposure="data_at_rest",
                        data_ttl_years=15,
                        remediation_hint="Compliant with NIST PQC / 256-bit symmetric standards",
                    )
                )
    return findings


def scan_k8s_mtls_secrets(namespace: str = "default") -> list[CryptoFinding]:
    from kubernetes import client, config
    from src.cbom.semantic import _pq_level
    from src.redteam.tls_probe import PQ_SIG_OIDS
    try:
        config.load_incluster_config()  # running as a Pod / Job inside the cluster
    except config.ConfigException:
        config.load_kube_config()
    v1 = client.CoreV1Api()
    findings: list[CryptoFinding] = []
    for secret in v1.list_namespaced_secret(namespace).items:
        if secret.type != "kubernetes.io/tls" or not secret.data or "tls.crt" not in secret.data:
            continue
        cert_pem = base64.b64decode(secret.data["tls.crt"])
        cert = x509.load_pem_x509_certificate(cert_pem)
        oid = cert.public_key_algorithm_oid.dotted_string
        pq_alg = PQ_SIG_OIDS.get(oid)
        if pq_alg:
            sig_pq = cert.signature_algorithm_oid.dotted_string in PQ_SIG_OIDS
            lvl = _pq_level(pq_alg) if sig_pq else 0
            findings.append(
                CryptoFinding(
                    source="k8s_mtls",
                    location=f"k8s://{namespace}/{secret.metadata.name}",
                    algorithm=pq_alg,
                    primitive="signature",
                    nist_quantum_level=lvl,
                    exposure="internal",
                    data_ttl_years=7,
                    remediation_hint="Quantum-safe (FIPS 204/205)" if lvl > 0 else "Leaf key is PQC but signed by a classical CA; migrate issuer chain",
                )
            )
            continue
        pub_key = cert.public_key()
        if isinstance(pub_key, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey)):
            alg = f"RSA-{pub_key.key_size}" if isinstance(pub_key, rsa.RSAPublicKey) else f"ECC-{pub_key.curve.name}"
            findings.append(
                CryptoFinding(
                    source="k8s_mtls",
                    location=f"k8s://{namespace}/{secret.metadata.name}",
                    algorithm=alg,
                    primitive="signature",
                    nist_quantum_level=0,
                    exposure="internal",
                    data_ttl_years=7,
                    remediation_hint="Enable hybrid X25519MLKEM768 mTLS or ML-DSA cert rotation",
                )
            )
    return findings


def scan_gcp_kms(project_id: str, location: str = "global") -> list[CryptoFinding]:
    """Scan Google Cloud KMS key rings & crypto keys (supports ML-DSA / SLH-DSA / ML-KEM)."""
    from google.cloud import kms  # optional dependency
    from src.cbom.semantic import _pq_level

    client = kms.KeyManagementServiceClient()
    parent = f"projects/{project_id}/locations/{location}"
    findings: list[CryptoFinding] = []
    for ring in client.list_key_rings(request={"parent": parent}):
        for key in client.list_crypto_keys(request={"parent": ring.name}):
            tpl = getattr(key, "version_template", None)
            alg_obj = getattr(tpl, "algorithm", None)
            alg = getattr(alg_obj, "name", str(alg_obj or "UNKNOWN"))
            alg_u = alg.upper()
            if any(p in alg_u for p in ("ML_DSA", "SLH_DSA", "ML_KEM", "PQ_SIGN", "PQ_KEM")):
                lvl = _pq_level(alg_u)
                prim = "kem" if "KEM" in alg_u else "signature"
                findings.append(CryptoFinding(
                    source="gcp_kms", location=key.name, algorithm=alg, primitive=prim,
                    nist_quantum_level=lvl, exposure="data_at_rest", data_ttl_years=15,
                    remediation_hint="Quantum-safe (FIPS 203/204/205) in Cloud KMS",
                ))
            elif "GOOGLE_SYMMETRIC_ENCRYPTION" in alg_u or "AES_256" in alg_u:
                findings.append(CryptoFinding(
                    source="gcp_kms", location=key.name, algorithm="AES-256-GCM", primitive="ae",
                    nist_quantum_level=5, exposure="data_at_rest", data_ttl_years=15,
                    remediation_hint="Compliant with CNSA 2.0 256-bit symmetric standards",
                ))
            elif any(c in alg_u for c in ("RSA", "EC_SIGN", "EC_DECRYPT", "ECDH")):
                prim = "signature" if "SIGN" in alg_u else ("key-agree" if "ECDH" in alg_u else "pke")
                findings.append(CryptoFinding(
                    source="gcp_kms", location=key.name, algorithm=f"GCP-KMS-{alg}", primitive=prim,
                    nist_quantum_level=0, exposure="data_at_rest", data_ttl_years=15,
                    remediation_hint="Migrate to GCP Cloud KMS PQ_SIGN_ML_DSA_65 / PQ_SIGN_ML_DSA_87 or symmetric AES-256",
                ))
    return findings


def scan_azure_keyvault(vault_url: str, credential=None) -> list[CryptoFinding]:
    """Scan Azure Key Vault / Managed HSM keys."""
    from azure.keyvault.keys import KeyClient  # optional dependency

    if credential is None:
        from azure.identity import DefaultAzureCredential
        credential = DefaultAzureCredential()
    client = KeyClient(vault_url=vault_url, credential=credential)
    findings: list[CryptoFinding] = []
    for props in client.list_properties_of_keys():
        if not props.enabled:
            continue
        key = client.get_key(props.name)
        kty = str(getattr(key, "key_type", "") or "").upper()
        if "RSA" in kty or "EC" in kty:
            findings.append(CryptoFinding(
                source="azure_kv", location=f"{vault_url.rstrip('/')}/keys/{props.name}",
                algorithm=f"Azure-KV-{kty}", primitive="pke" if "RSA" in kty else "signature",
                nist_quantum_level=0, exposure="data_at_rest", data_ttl_years=15,
                remediation_hint="Plan rotation to PQC-capable Managed HSM / AES-256 symmetric wrapping",
            ))
        elif "OCT" in kty:
            findings.append(CryptoFinding(
                source="azure_kv", location=f"{vault_url.rstrip('/')}/keys/{props.name}",
                algorithm="AES-256", primitive="ae", nist_quantum_level=5,
                exposure="data_at_rest", data_ttl_years=15,
                remediation_hint="Symmetric key in Azure Key Vault",
            ))
    return findings


def scan_vault_transit(vault_addr: str, token: str, mount_point: str = "transit",
                       timeout: float = 8.0) -> list[CryptoFinding]:
    """Scan HashiCorp Vault Transit secrets engine keys via HTTP API (no extra dependencies)."""
    import json
    import urllib.request

    base = vault_addr.rstrip("/")
    mount = mount_point.strip("/")

    def _req(path: str, method: str = "GET") -> dict:
        req = urllib.request.Request(f"{base}/v1/{mount}/{path}", method=method, headers={"X-Vault-Token": token})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    names = (_req("keys", method="LIST").get("data") or {}).get("keys") or []
    findings: list[CryptoFinding] = []
    for name in names:
        meta = (_req(f"keys/{name}").get("data") or {})
        ktype = str(meta.get("type", "unknown")).lower()
        loc = f"{base}/v1/{mount}/keys/{name}"
        if ktype.startswith(("rsa-", "ecdsa-", "ed25519")):
            prim = "signature" if ktype.startswith(("ecdsa-", "ed25519")) else "pke"
            findings.append(CryptoFinding(
                source="vault_transit", location=loc, algorithm=f"Vault-{ktype.upper()}", primitive=prim,
                nist_quantum_level=0, exposure="data_at_rest", data_ttl_years=15,
                remediation_hint="Migrate Vault Transit key to aes256-gcm96 (symmetric) or PQC plugin (ML-DSA / ML-KEM)",
            ))
        elif ktype.startswith(("aes256", "chacha20")):
            findings.append(CryptoFinding(
                source="vault_transit", location=loc, algorithm=f"Vault-{ktype.upper()}", primitive="ae",
                nist_quantum_level=5, exposure="data_at_rest", data_ttl_years=15,
                remediation_hint="Compliant with CNSA 2.0 256-bit symmetric standards",
            ))
        elif ktype.startswith("aes128"):
            findings.append(CryptoFinding(
                source="vault_transit", location=loc, algorithm="AES-128-GCM", primitive="block-cipher",
                nist_quantum_level=0, exposure="data_at_rest", data_ttl_years=15,
                remediation_hint="Rotate Vault Transit key from aes128-gcm96 to aes256-gcm96 (CNSA 2.0)",
            ))
    return findings
