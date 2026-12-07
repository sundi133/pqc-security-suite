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
                findings.append(
                    CryptoFinding(
                        source="aws_kms",
                        location=arn,
                        algorithm=spec,
                        primitive="kem" if "KEM" in spec else ("signature" if "DSA" in spec else "ae"),
                        nist_quantum_level=3,
                        exposure="data_at_rest",
                        data_ttl_years=15,
                        remediation_hint="Compliant with NIST PQC / 256-bit symmetric standards",
                    )
                )
    return findings


def scan_k8s_mtls_secrets(namespace: str = "default") -> list[CryptoFinding]:
    from kubernetes import client, config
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
