"""Pattern-based discovery of quantum-vulnerable cryptography outside Python.

Python gets a real AST pass (ast_scanner.py). Other languages, TLS configs and
infrastructure-as-code are matched with targeted regexes. Each finding records the
detector and the matched source line as evidence, so the agent (and the auditor)
can judge every hit. Certificates and keys on disk are parsed with `cryptography`.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from src.cbom.ast_scanner import CryptoFinding
from src.cbom.toolchain_scanner import is_toolchain_file, scan_toolchain

KEM_HINT = "Migrate key establishment to hybrid X25519MLKEM768 / ML-KEM-768 (FIPS 203) via CryptoAgileEngine"
SIG_HINT = "Migrate signatures to ML-DSA-65 (FIPS 204) via CryptoAgileEngine; plan dual-signing during rollout"
PKE_HINT = "Replace RSA encryption with hybrid ML-KEM-768 + AES-256-GCM envelopes (VersionedEnvelopeManager)"
TLS_HINT = "Enable the hybrid X25519MLKEM768 group (OpenSSL 3.5+, Go 1.24+, BoringSSL) and require TLS 1.3"
KMS_HINT = "Rotate to ML_KEM_768 / ML_DSA_65 key specs and re-wrap data keys"


@dataclass(frozen=True)
class Rule:
    rule_id: str
    pattern: re.Pattern
    algorithm: str  # may reference regex groups, e.g. "{1}"
    primitive: str
    exposure: str
    ttl: int
    hint: str
    level: int = 0  # NIST PQ security level; > 0 marks an already quantum-safe asset


def _r(rule_id, regex, algorithm, primitive, exposure="internal", ttl=10, hint=KEM_HINT, flags=0, level=0):
    return Rule(rule_id, re.compile(regex, flags), algorithm, primitive, exposure, ttl, hint, level)


PQ_DONE = "Quantum-safe (FIPS 203/204/205): keep, and track parameter-set policy"


def _pq(rule_id, regex, algorithm, primitive, level=3, flags=0):
    return _r(rule_id, regex, algorithm, primitive, "internal", 10, PQ_DONE, flags, level)


# Positive detections: the inventory must show what is already migrated, not only what is broken.
PQ_RULES_JVM = [
    _pq("java-pq-kem", r'KEM\.getInstance\(\s*"(ML-KEM(?:-\d+)?)"', "{1}", "kem"),
    _pq("java-pq-sig", r'(?:Signature|KeyPairGenerator)\.getInstance\(\s*"(ML-DSA(?:-\d+)?|SLH-DSA[\w-]*)"', "{1}",
        "signature"),
]
PQ_RULES_GO = [
    _pq("go-pq-mlkem", r"\bmlkem\.(?:GenerateKey|NewEncapsulationKey|NewDecapsulationKey)(768|1024)\b", "ML-KEM-{1}", "kem"),
    _pq("go-pq-tls", r"\btls\.(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)\b", "{1}", "key-agree"),
]
PQ_RULES_PY = [
    _pq("py-oqs-kem", r"oqs\.KeyEncapsulation\(\s*['\"](ML-KEM-\d+)['\"]", "{1}", "kem"),
    _pq("py-oqs-sig", r"oqs\.Signature\(\s*['\"](ML-DSA-\d+|SLH-DSA[\w-]*|FN-DSA-\d+|Falcon-\d+)['\"]", "{1}", "signature"),
]
PQ_RULES_CONFIG = [
    _pq("config-pq-groups", r"^\s*(?:ssl_ecdh_curve|Groups|Curves|ssl-default-bind-curves|ecdh_curves\s*:|"
        r"SSLOpenSSLConfCmd\s+(?:Curves|Groups))\s*=?\s*\[?([^;\n\]]*MLKEM[^;\n\]]*)", "TLS-groups:{1}", "key-agree",
        flags=re.M | re.I),
    _pq("ssh-pq-kex", r"^\s*KexAlgorithms\s+(\S*mlkem\S*)", "SSH-KEX:{1}", "key-agree", flags=re.M | re.I),
]


_CLASSIC_KP = r"(RSA|EC|DSA|DH|DiffieHellman|ECDH|ECDSA|XDH|X25519|X448|Ed25519|Ed448|EdDSA)"

JAVA_RULES = [
    _r("java-keypairgen", r'KeyPairGenerator\.getInstance\(\s*"' + _CLASSIC_KP + r'"', "{1}", "pke"),
    _r("java-keyagreement", r'KeyAgreement\.getInstance\(\s*"(ECDH|DH|DiffieHellman|XDH|X25519|X448)"', "{1}", "key-agree"),
    _r("java-signature", r'Signature\.getInstance\(\s*"(\w*with(?:RSA|ECDSA|DSA)\w*|Ed25519|Ed448|EdDSA|RSASSA-PSS)"',
       "{1}", "signature", hint=SIG_HINT),
    _r("java-cipher-rsa", r'Cipher\.getInstance\(\s*"(RSA[^"]*)"', "{1}", "pke", "data_at_rest", 15, PKE_HINT),
    _r("java-jwt", r"(?:SignatureAlgorithm|Algorithm|JWSAlgorithm)\.(RS256|RS384|RS512|ES256|ES384|ES512|PS256|RSA256|RSA512|ECDSA256|ECDSA384)\b",
       "JWT-{1}", "signature", "external", 3, SIG_HINT),
    _r("java-tls-groups", r"setNamedGroups\(\s*new\s+String\[\]\s*\{(?![^}]*MLKEM)([^}]*)\}", "TLS-groups:{1}",
       "key-agree", "external", 10, TLS_HINT),
]

GO_RULES = [
    _r("go-rsa-keygen", r"\brsa\.GenerateKey\(", "RSA", "pke"),
    _r("go-rsa-encrypt", r"\brsa\.(EncryptOAEP|EncryptPKCS1v15)\(", "RSA-{1}", "pke", "data_at_rest", 15, PKE_HINT),
    _r("go-rsa-sign", r"\brsa\.(SignPKCS1v15|SignPSS)\(", "RSA-{1}", "signature", hint=SIG_HINT),
    _r("go-ecdsa", r"\becdsa\.(GenerateKey|Sign|SignASN1)\(", "ECDSA", "signature", hint=SIG_HINT),
    _r("go-ecdh", r"\becdh\.(P256|P384|P521|X25519)\(\)", "ECDH-{1}", "key-agree"),
    _r("go-ed25519", r"\bed25519\.GenerateKey\(", "Ed25519", "signature", hint=SIG_HINT),
    _r("go-dsa", r"\bdsa\.GenerateKey\(", "DSA", "signature", hint=SIG_HINT),
    _r("go-jwt", r"\bjwt\.SigningMethod(RS256|RS384|RS512|ES256|ES384|ES512|PS256)\b",
       "JWT-{1}", "signature", "external", 3, SIG_HINT),
    # crypto/tls: explicit CurvePreferences without X25519MLKEM768 disables Go 1.24's default hybrid group
    _r("go-tls-curves", r"CurvePreferences\s*:\s*\[\]tls\.CurveID\{(?![^}]*MLKEM)([^}]*)\}",
       "TLS-groups:{1}", "key-agree", "external", 10, TLS_HINT),
]

JS_RULES = [
    _r("js-keypair", r"generateKeyPair(?:Sync)?\(\s*['\"](rsa|rsa-pss|ec|dsa|dh|ed25519|ed448|x25519|x448)['\"]",
       "{1}", "pke"),
    _r("js-dh", r"\bcreate(DiffieHellman|ECDH)\(", "{1}", "key-agree"),
    _r("js-rsa-encrypt", r"\b(publicEncrypt|privateDecrypt)\(", "RSA-{1}", "pke", "data_at_rest", 15, PKE_HINT),
    _r("js-webcrypto", r"name\s*:\s*['\"](RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH)['\"]", "WebCrypto-{1}", "pke"),
    _r("js-forge-rsa", r"\bpki\.rsa\.generateKeyPair\(", "RSA", "pke"),
    _r("js-jwt", r"algorithms?\s*:\s*\[?\s*['\"](RS256|RS384|RS512|ES256|ES384|ES512|PS256)['\"]",
       "JWT-{1}", "signature", "external", 3, SIG_HINT),
    _r("js-tls-ecdhcurve", r"ecdhCurve\s*:\s*['\"](?![^'\"]*MLKEM)([^'\"]+)['\"]", "TLS-groups:{1}", "key-agree",
       "external", 10, TLS_HINT),
]

CSHARP_RULES = [
    _r("cs-create", r"\b(RSA|ECDsa|ECDiffieHellman|DSA)\.Create\(", "{1}", "pke"),
    _r("cs-rsa-csp", r"\bnew\s+(RSACryptoServiceProvider|DSACryptoServiceProvider)\(", "{1}", "pke"),
]

RUST_RULES = [
    _r("rs-rsa", r"\bRsaPrivateKey::new\(", "RSA", "pke"),
    _r("rs-ring-rsa", r"\bsignature::(RSA_PKCS1_\w+|RSA_PSS_\w+|ECDSA_P\d+_\w+)", "{1}", "signature", hint=SIG_HINT),
    _r("rs-dalek", r"\b(x25519_dalek|ed25519_dalek)::", "{1}", "key-agree"),
    _r("rs-p256", r"\b(p256|p384)::ecdsa::", "ECDSA-{1}", "signature", hint=SIG_HINT),
]

C_RULES = [
    _r("c-openssl-rsa", r"\b(RSA_generate_key_ex|RSA_public_encrypt|RSA_private_decrypt)\(", "RSA-{1}", "pke"),
    _r("c-openssl-ec", r"\b(EC_KEY_new_by_curve_name|ECDSA_sign|ECDH_compute_key)\(", "ECC-{1}", "key-agree"),
    _r("c-openssl-dh", r"\b(DH_generate_key|DH_compute_key)\(", "DH", "key-agree"),
    _r("c-openssl-evp", r"\bEVP_PKEY_(RSA|EC|DH|DSA)\b", "EVP-{1}", "pke"),
    _r("c-groups-no-mlkem", r"SSL_CTX_set1_groups_list\([^;]*\"(?![^\"]*MLKEM)([^\"]+)\"", "TLS-groups:{1}",
       "key-agree", "external", 10, TLS_HINT),
]

CONFIG_RULES = [
    # nginx / OpenSSL config: KEX groups that don't include ML-KEM
    _r("nginx-ecdh-curve", r"^\s*ssl_ecdh_curve\s+(?![^;]*MLKEM)([^;]+);", "TLS-groups:{1}", "key-agree",
       "external", 10, TLS_HINT, re.M | re.I),
    _r("openssl-groups", r"^\s*(?:Groups|Curves)\s*=\s*(?![^\n]*MLKEM)(\S+)", "TLS-groups:{1}", "key-agree",
       "external", 10, TLS_HINT, re.M | re.I),
    _r("nginx-no-tls13", r"^\s*ssl_protocols\s+(?![^;]*TLSv1\.3)([^;]+);", "TLS-protocols:{1}", "key-agree",
       "external", 10, "TLS 1.3 is required for hybrid ML-KEM key exchange; add TLSv1.3", re.M),
    # Terraform / CloudFormation (AWS, GCP, Azure, HashiCorp Vault)
    _r("tf-kms-spec", r"(?:customer_master_key_spec|key_spec|KeySpec)\"?\s*[=:]\s*\"?(RSA_\d+|ECC_\w+)",
       "AWS-KMS-{1}", "pke", "data_at_rest", 15, KMS_HINT),
    _r("tf-gcp-kms-alg", r"algorithm\s*=\s*\"((?:RSA_SIGN|RSA_DECRYPT|EC_SIGN|EC_DECRYPT)_\w+)\"",
       "GCP-KMS-{1}", "pke", "data_at_rest", 15,
       "Rotate GCP KMS key to PQ_SIGN_ML_DSA_65 / PQ_SIGN_ML_DSA_87 or GOOGLE_SYMMETRIC_ENCRYPTION"),
    _r("tf-azure-kv-key", r"key_type\s*=\s*\"(RSA|RSA-HSM|EC|EC-HSM)\"",
       "Azure-KV-{1}", "pke", "data_at_rest", 15,
       "Plan rotation of Azure Key Vault asymmetric key to PQC-capable HSM / AES-256"),
    _r("tf-vault-transit", r"^\s*type\s*=\s*\"(rsa-\d+|ecdsa-p\d+|ed25519|aes128-gcm96)\"",
       "Vault-{1}", "pke", "data_at_rest", 15,
       "Rotate Vault Transit key to aes256-gcm96 or PQC plugin", re.M),
    _r("tf-tls-private-key", r"algorithm\s*=\s*\"(RSA|ECDSA|ED25519)\"", "{1}", "pke"),
    _r("aws-elb-policy-no-pq", r"(?:ssl_policy|SslPolicy)\"?\s*[=:]\s*\"?(ELBSecurityPolicy-(?![^\"\s]*PQ)[\w-]+)",
       "AWS-ELB-{1}", "key-agree", "external", 10,
       "Switch to a post-quantum ELB policy (e.g. ELBSecurityPolicy-TLS13-1-2-PQ-*)"),
    # Java system property / Spring / Envoy / HAProxy / Apache / ingress-nginx
    _r("jdk-named-groups", r"jdk\.tls\.namedGroups\s*[=:]\s*\"?(?![^\n\"]*MLKEM)([^\n\"]+)", "TLS-groups:{1}", "key-agree",
       "external", 10, TLS_HINT),
    _r("envoy-ecdh-curves", r"ecdh_curves\s*:\s*\[?(?![^\]\n]*MLKEM)([^\]\n]+)", "TLS-groups:{1}", "key-agree",
       "external", 10, TLS_HINT),
    _r("haproxy-curves", r"^\s*(?:ssl-default-bind-curves|curves)\s+(?![^\n]*MLKEM)(\S+)", "TLS-groups:{1}", "key-agree",
       "external", 10, TLS_HINT, re.M),
    _r("apache-curves", r"SSLOpenSSLConfCmd\s+(?:Curves|Groups)\s+(?![^\n]*MLKEM)(\S+)", "TLS-groups:{1}", "key-agree",
       "external", 10, TLS_HINT),
    _r("ingress-nginx-curve", r"ssl-ecdh-curve\"?\s*:\s*\"?(?![^\n]*MLKEM)([^\"\n]+)", "TLS-groups:{1}", "key-agree",
       "external", 10, TLS_HINT),
    # OpenSSH server/client: KexAlgorithms without ML-KEM / sntrup hybrids
    _r("ssh-kex", r"^\s*KexAlgorithms\s+(?![^\n]*(?:mlkem|sntrup))(\S+)", "SSH-KEX:{1}", "key-agree", "external", 10,
       "Add mlkem768x25519-sha256 (OpenSSH 9.9+) first in KexAlgorithms", re.M | re.I),
    # Kubernetes / cert-manager
    _r("k8s-cert-algorithm", r"^\s*algorithm:\s*(RSA|ECDSA)\s*$", "cert-manager-{1}", "signature",
       "internal", 7, "Plan ML-DSA certificate rotation; enable hybrid X25519MLKEM768 for mTLS", re.M),
]

EXT_RULES: dict[str, tuple[str, list[Rule]]] = {}
for _exts, _lang, _rules in [
    ((".java", ".kt", ".kts", ".scala", ".groovy"), "jvm", JAVA_RULES),
    ((".go",), "go", GO_RULES),
    ((".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"), "javascript", JS_RULES),
    ((".cs",), "csharp", CSHARP_RULES),
    ((".rs",), "rust", RUST_RULES),
    ((".c", ".h", ".cc", ".cpp", ".hpp", ".cxx"), "c-cpp", C_RULES),
    ((".conf", ".cnf", ".cfg", ".ini", ".yaml", ".yml", ".tf", ".hcl", ".json", ".toml", ".properties", ".template"),
     "config", CONFIG_RULES),
]:
    for _e in _exts:
        EXT_RULES[_e] = (_lang, _rules)

_PQ_BY_RULESET = {id(JAVA_RULES): PQ_RULES_JVM, id(GO_RULES): PQ_RULES_GO, id(CONFIG_RULES): PQ_RULES_CONFIG}


_PQ_LEVELS = {
    "ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5, "MLKEM1024": 5,
    "ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5,
    "SLH-DSA-SHA2-128": 1, "SLH-DSA-SHAKE-128": 1,
    "SLH-DSA-SHA2-192": 3, "SLH-DSA-SHAKE-192": 3,
    "SLH-DSA-SHA2-256": 5, "SLH-DSA-SHAKE-256": 5,
    "FN-DSA-512": 1, "FALCON-512": 1, "FN-DSA-1024": 5, "FALCON-1024": 5,
}


def _level_for(alg: str, rule: Rule) -> int:
    """NIST security category from the parameter set when it is named, else the rule's default."""
    return next((lvl for name, lvl in _PQ_LEVELS.items() if name in alg.upper()), rule.level)


def scan_python_pq(text: str, rel_path: str) -> list[CryptoFinding]:
    """Already-migrated PQC in Python (the AST pass only reports vulnerable crypto)."""
    return scan_text(text, rel_path, PQ_RULES_PY, "python")


CERT_EXTS = {".pem", ".crt", ".cer", ".der", ".key", ".p8", ".p12", ".pfx", ".pub"}
SSH_KEY_FILENAMES = {"authorized_keys", "id_rsa", "id_ecdsa", "id_ed25519", "id_dsa"}
CONFIG_FILENAMES = {"nginx.conf", "openssl.cnf", "haproxy.cfg", "httpd.conf", "ssl.conf", "sshd_config", "ssh_config",
                    "java.security"}


def classify(path: Path) -> str | None:
    """Return the scanner language for a path, or None if no scanner covers it."""
    suffix = path.suffix.lower()
    if suffix == ".py":
        return "python"
    if suffix in CERT_EXTS or path.name in SSH_KEY_FILENAMES:
        return "certificate"
    if path.name in CONFIG_FILENAMES:
        return "config"
    hit = EXT_RULES.get(suffix)
    if hit:
        return hit[0]
    return "toolchain" if is_toolchain_file(path) else None


def scan_text(text: str, rel_path: str, rules: list[Rule], lang: str) -> list[CryptoFinding]:
    findings = []
    for rule in rules + _PQ_BY_RULESET.get(id(rules), []):
        for m in rule.pattern.finditer(text):
            line_no = text.count("\n", 0, m.start()) + 1
            line = text.splitlines()[line_no - 1] if text else ""
            if line.lstrip().startswith(("//", "#", "*", "/*", "--")):
                continue  # commented out
            alg = rule.algorithm
            for i, g in enumerate(m.groups(), start=1):
                alg = alg.replace("{%d}" % i, (g or "").strip())
            findings.append(CryptoFinding(
                source=f"code:{lang}",
                location=f"{rel_path}:{line_no}",
                algorithm=alg,
                primitive=rule.primitive,
                nist_quantum_level=_level_for(alg, rule) if rule.level else 0,
                exposure=rule.exposure,
                data_ttl_years=rule.ttl,
                remediation_hint=rule.hint,
                detector=rule.rule_id,
                evidence=line.strip()[:200],
            ))
    return findings


def _key_family(key) -> tuple[str, str] | None:
    if isinstance(key, rsa.RSAPublicKey | rsa.RSAPrivateKey):
        return f"RSA-{key.key_size}", "pke"
    if isinstance(key, ec.EllipticCurvePublicKey | ec.EllipticCurvePrivateKey):
        return f"ECC-{key.curve.name}", "signature"
    if isinstance(key, dsa.DSAPublicKey | dsa.DSAPrivateKey):
        return f"DSA-{key.key_size}", "signature"
    if isinstance(key, ed25519.Ed25519PublicKey | ed25519.Ed25519PrivateKey | ed448.Ed448PublicKey | ed448.Ed448PrivateKey):
        return type(key).__name__.replace("PublicKey", "").replace("PrivateKey", "").lstrip("_"), "signature"
    return None


_PEM_HEADER = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----")
_SSH_PUB_LINE = re.compile(r"^(?:[^#\s]+\s+)?(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+[A-Za-z0-9+/=]{20,}", re.M)


def _scan_pkcs12(data: bytes, rel_path: str) -> list[CryptoFinding]:
    from cryptography.hazmat.primitives.serialization import pkcs12
    from src.cbom.semantic import _pq_level
    from src.redteam.tls_probe import PQ_SIG_OIDS

    try:
        key, cert, _ = pkcs12.load_key_and_certificates(data, password=None)
    except Exception:  # noqa: BLE001 - password-protected PKCS#12 still inventoried for review
        return [CryptoFinding(
            source="certificate", location=rel_path, algorithm="PKCS12-Keystore", primitive="pke",
            nist_quantum_level=0, exposure="internal", data_ttl_years=5,
            remediation_hint="Password-protected PKCS#12 keystore in repo: inspect key algorithm and plan ML-DSA rotation",
            detector="pkcs12-parser", evidence="encrypted PKCS#12 keystore (password required)",
        )]
    findings: list[CryptoFinding] = []
    if cert is not None:
        oid = cert.public_key_algorithm_oid.dotted_string
        pq_alg = PQ_SIG_OIDS.get(oid)
        if pq_alg:
            sig_pq = cert.signature_algorithm_oid.dotted_string in PQ_SIG_OIDS
            lvl = _pq_level(pq_alg) if sig_pq else 0
            findings.append(CryptoFinding(
                source="certificate", location=rel_path, algorithm=pq_alg, primitive="signature",
                nist_quantum_level=lvl, exposure="internal", data_ttl_years=5,
                remediation_hint=PQ_DONE if lvl > 0 else "Migrate issuer CA to ML-DSA",
                detector="pkcs12-parser", evidence=f"PKCS#12 cert subject={cert.subject.rfc4514_string()[:80]}",
            ))
        else:
            fam = _key_family(cert.public_key()) or (_key_family(key) if key is not None else None)
            if fam:
                findings.append(CryptoFinding(
                    source="certificate", location=rel_path, algorithm=fam[0], primitive=fam[1],
                    nist_quantum_level=0, exposure="internal", data_ttl_years=5,
                    remediation_hint="Re-issue PKCS#12 keystore with ML-DSA/composite cert and remove keystores from source control",
                    detector="pkcs12-parser", evidence=f"PKCS#12 cert subject={cert.subject.rfc4514_string()[:80]}",
                ))
    return findings


def _scan_ssh_keys(data: bytes, rel_path: str) -> list[CryptoFinding]:
    text = data.decode("utf-8", errors="replace")
    findings: list[CryptoFinding] = []
    for m in _SSH_PUB_LINE.finditer(text):
        line_no = text.count("\n", 0, m.start()) + 1
        ktype = m.group(1)
        findings.append(CryptoFinding(
            source="certificate", location=f"{rel_path}:{line_no}", algorithm=f"SSH-{ktype}", primitive="signature",
            nist_quantum_level=0, exposure="internal", data_ttl_years=5,
            remediation_hint="Classical SSH key: enable mlkem768x25519-sha256 KEX and track OpenSSH ML-DSA key support",
            detector="ssh-key-parser", evidence=f"OpenSSH public key ({ktype})",
        ))
    return findings


def scan_certificate_file(data: bytes, rel_path: str) -> list[CryptoFinding]:
    """Identify the public-key algorithm of certificates / keys. Private key bytes are never stored or emitted."""
    from cryptography.hazmat.primitives.serialization import load_der_public_key, load_pem_private_key, load_pem_public_key
    from src.cbom.semantic import _pq_level
    from src.redteam.tls_probe import PQ_SIG_OIDS

    lower_rel = rel_path.lower()
    if lower_rel.endswith((".p12", ".pfx")):
        return _scan_pkcs12(data, rel_path)
    if lower_rel.endswith(".pub") or Path(rel_path).name == "authorized_keys":
        return _scan_ssh_keys(data, rel_path)

    findings = []
    blocks = list(_PEM_HEADER.finditer(data))
    items = []
    if blocks:
        for m in blocks:
            label = m.group(1).decode()
            end = data.find(f"-----END {label}-----".encode(), m.end())
            if end == -1:
                continue
            items.append((label, data[m.start(): end + len(label) + 14]))
    else:
        items.append(("DER", data))

    for label, blob in items:
        family = None
        note = label
        pq_level = 0
        try:
            if label in ("CERTIFICATE", "DER"):
                cert = x509.load_pem_x509_certificate(blob) if label == "CERTIFICATE" else x509.load_der_x509_certificate(blob)
                oid = cert.public_key_algorithm_oid.dotted_string
                pq_alg = PQ_SIG_OIDS.get(oid)
                if pq_alg:
                    family = (pq_alg, "signature")
                    sig_pq = cert.signature_algorithm_oid.dotted_string in PQ_SIG_OIDS
                    pq_level = _pq_level(pq_alg) if sig_pq else 0
                else:
                    family = _key_family(cert.public_key())
                note = f"certificate subject={cert.subject.rfc4514_string()[:80]} expires={cert.not_valid_after_utc.date()}"
            elif label == "PUBLIC KEY":
                family = _key_family(load_pem_public_key(blob))
            elif label == "OPENSSH PRIVATE KEY":
                family = ("SSH-PRIVATE-KEY", "signature")
                note = "OPENSSH PRIVATE KEY committed to the repository (secret hygiene issue)"
            elif label in ("RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY", "PRIVATE KEY"):
                family = _key_family(load_pem_private_key(blob, password=None))
                note = f"{label} committed to the repository (secret hygiene issue)"
            elif label == "ENCRYPTED PRIVATE KEY":
                note = "encrypted private key committed to the repository; algorithm not inspectable"
        except Exception:  # noqa: BLE001 - malformed or unsupported blobs are recorded in the ledger, not fatal
            if label == "DER":
                try:
                    family = _key_family(load_der_public_key(blob))
                except Exception:  # noqa: BLE001
                    return []
            elif "PRIVATE KEY" in label:
                family = (label.split(" PRIVATE")[0] or "UNKNOWN", "pke")
        if family is None and "PRIVATE KEY" not in label:
            continue
        alg, prim = family or ("UNKNOWN-KEY", "pke")
        hint = (PQ_DONE if pq_level > 0 else
                "Re-issue with ML-DSA (or a hybrid/composite certificate) and rotate; "
                "remove private keys from source control")
        findings.append(CryptoFinding(
            source="certificate",
            location=rel_path,
            algorithm=alg,
            primitive=prim,
            nist_quantum_level=pq_level,
            exposure="external" if label == "CERTIFICATE" else "internal",
            data_ttl_years=5,
            remediation_hint=hint,
            detector="pem-parser",
            evidence=note[:200],
        ))
    return findings


def scan_file(path: Path, rel_path: str) -> tuple[str | None, list[CryptoFinding]]:
    """Scan one non-Python file. Returns (language, findings)."""
    lang = classify(path)
    if lang is None or lang == "python":
        return lang, []
    data = path.read_bytes()
    if lang == "certificate":
        return lang, scan_certificate_file(data, rel_path)
    text = data.decode("utf-8", errors="replace")
    findings = scan_toolchain(text, rel_path, "Dockerfile" if path.name not in ("go.mod", "pom.xml", "build.gradle",
                              "build.gradle.kts", ".java-version", ".tool-versions") else path.name) \
        if is_toolchain_file(path) else []
    if lang == "toolchain":
        return lang, findings
    rules = CONFIG_RULES if path.name in CONFIG_FILENAMES else EXT_RULES[path.suffix.lower()][1]
    return lang, findings + scan_text(text, rel_path, rules, lang)
