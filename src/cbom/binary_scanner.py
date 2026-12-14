"""Breakthrough 3: Binary, Container Image (OCI), JAR & Data-at-Rest Crypto Discovery.

Closes the 80% enterprise blind spot where source code isn't available or where
Harvest-Now-Decrypt-Later (HNDL) risk lives in long-lived encrypted storage:
  * Compiled ELF / Mach-O / PE binaries & shared libraries (OpenSSL < 3.5, Go < 1.24, RSA/ECDSA/MD5/DES symbols)
  * Java / JVM `.jar`, `.war`, `.ear` & Python `.whl` archives (bytecode strings, BouncyCastle/Nimbus manifests)
  * Exported Docker / OCI container image `.tar` archives (OS base image OpenSSL version, layers, certs, JARs)
  * Data-at-Rest configs (Terraform/YAML/SQL: S3/RDS/BigQuery/Azure CMEK RSA wrapping, Postgres pgcrypto, Kafka TLS 1.2)
"""
from __future__ import annotations

import io
import json
import re
import tarfile
import zipfile
from pathlib import Path

from src.cbom.ast_scanner import CryptoFinding
from src.cbom.risk_and_bom import build_cyclonedx_1_7_cbom, validate_cyclonedx_cbom

_OPENSSL_VER_RE = re.compile(rb"OpenSSL\s+(\d+)\.(\d+)\.(\d+[a-z]?)", re.I)
_GO_VER_RE = re.compile(rb"\bgo1\.(\d+)(?:\.(\d+))?\b")
_PEM_CERT_RE = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)

_BINARY_VULN_SYMBOLS: tuple[tuple[bytes, str, str, str], ...] = (
    (b"RSA_public_encrypt", "RSA", "pke", "Replace RSA encryption in native binary with hybrid X25519+ML-KEM-768 (OpenSSL 3.5+ / liboqs)."),
    (b"RSA_sign", "RSA", "signature", "Migrate RSA signing in native binary to FIPS 204 ML-DSA-65 / composite signature."),
    (b"ECDSA_do_sign", "ECDSA", "signature", "Migrate ECDSA signing in native binary to FIPS 204 ML-DSA-65."),
    (b"EVP_PKEY_RSA", "RSA", "pke", "Replace EVP_PKEY_RSA usage with EVP_PKEY_ML_KEM_768 / ML-DSA-65."),
    (b"DES_ecb_encrypt", "DES", "symmetric", "Remove broken DES cipher immediately; migrate to AES-256-GCM."),
    (b"MD5_Init", "MD5", "hash", "Replace broken MD5 digest with SHA-384 / SHA-256."),
    (b"SHA1_Init", "SHA-1", "hash", "Replace deprecated SHA-1 digest with SHA-384 (CNSA 2.0)."),
)

_BINARY_SAFE_SYMBOLS: tuple[tuple[bytes, str, str, int], ...] = (
    (b"OQS_KEM_ml_kem_768", "ML-KEM-768", "kem", 3),
    (b"OQS_KEM_ml_kem_1024", "ML-KEM-1024", "kem", 5),
    (b"OQS_SIG_ml_dsa_65", "ML-DSA-65", "signature", 3),
    (b"X25519MLKEM768", "X25519MLKEM768", "kem", 3),
)

_JVM_PATTERNS: tuple[tuple[bytes, str, str, int, str], ...] = (
    (b"RSA/ECB/PKCS1Padding", "RSA", "pke", 0, "Replace RSA PKCS#1 v1.5 encryption in JVM artifact with hybrid ML-KEM-768 + AES-256-GCM (JDK 24+ / BC 1.79+)."),
    (b"RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "RSA-OAEP", "pke", 0, "Upgrade RSA-OAEP in JVM artifact to hybrid ML-KEM-768 (FIPS 203)."),
    (b"SHA256withRSA", "RSA", "signature", 0, "Plan migration from SHA256withRSA to FIPS 204 ML-DSA-65."),
    (b"SHA256withECDSA", "ECDSA", "signature", 0, "Plan migration from SHA256withECDSA to FIPS 204 ML-DSA-65."),
    (b"DiffieHellman", "DH", "key-agree", 0, "Replace classical Diffie-Hellman with hybrid X25519MLKEM768."),
    (b"ML-KEM-768", "ML-KEM-768", "kem", 3, "Quantum-safe FIPS 203 ML-KEM-768 detected in JVM artifact."),
    (b"ML-DSA-65", "ML-DSA-65", "signature", 3, "Quantum-safe FIPS 204 ML-DSA-65 detected in JVM artifact."),
)

_DAR_RULES: tuple[tuple[re.Pattern, str, str, int, int, str], ...] = (
    (
        re.compile(r"pgp_pub_encrypt|pgp_sym_encrypt\s*\([^)]*(?:3des|bf|cast5|aes128)", re.I),
        "PGP-RSA/Weak-Symmetric", "pke", 0, 15,
        "Postgres pgcrypto classical/weak at-rest encryption detected; re-wrap long-lived columns with hybrid ML-KEM-768 + AES-256-GCM envelopes.",
    ),
    (
        re.compile(r"customer_master_key_spec\s*=\s*[\"']RSA_(?:2048|3072|4096)[\"']|key_spec\s*=\s*[\"']RSA_", re.I),
        "RSA-KMS-CMEK", "pke", 0, 15,
        "Cloud KMS RSA data-at-rest key wrapping is HNDL-vulnerable; migrate to symmetric AES-256 KMS or hybrid ML-KEM-768 envelope wrapping.",
    ),
    (
        re.compile(r"ssl\.enabled\.protocols\s*[:=]\s*[\"']?TLSv1\.[012](?![\d.,]*TLSv1\.3)", re.I),
        "TLSv1.2-Only-Broker", "key-agree", 0, 10,
        "Message broker (Kafka/RabbitMQ) restricted to TLS 1.2 cannot negotiate ML-KEM; enable TLS 1.3 with X25519MLKEM768.",
    ),
    (
        re.compile(r"sse_algorithm\s*=\s*[\"']AES256[\"']|storage_encrypted\s*=\s*true", re.I),
        "AES-256-At-Rest", "symmetric", 1, 15,
        "AES-256 storage encryption is Grover-resistant (128-bit post-quantum security); verify DEK key wrapping uses symmetric/PQC KEM rather than RSA.",
    ),
)

_OLD_OS_IMAGES: tuple[tuple[re.Pattern, str], ...] = (
    (re.compile(rb"Debian GNU/Linux (?:10|11|12)\b", re.I), "Debian <= 12 ships OpenSSL <= 3.0 (lacks native FIPS 203 ML-KEM); upgrade base image to Debian 13+."),
    (re.compile(rb"Ubuntu (?:20\.04|22\.04|24\.04)\b", re.I), "Ubuntu <= 24.04 ships OpenSSL <= 3.0 (lacks native ML-KEM); upgrade base image or bundle OpenSSL 3.5+."),
    (re.compile(rb"Alpine Linux v3\.(?:1\d|20|21)\b", re.I), "Alpine < 3.22 ships OpenSSL < 3.5; upgrade base image to Alpine 3.22+ for native ML-KEM."),
)


def _is_native_binary(raw: bytes) -> bool:
    return (
        raw.startswith(b"\x7fELF")
        or raw.startswith((b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe"))
        or raw.startswith(b"MZ")
    )


def scan_binary_bytes(raw: bytes, label: str) -> list[CryptoFinding]:
    """Inspect ELF / Mach-O / PE binary bytes for embedded crypto libraries and symbols."""
    findings: list[CryptoFinding] = []
    seen: set[tuple[str, str]] = set()

    # OpenSSL version string check
    for m in _OPENSSL_VER_RE.finditer(raw):
        major, minor, patch = int(m.group(1)), int(m.group(2)), m.group(3).decode("ascii", "replace")
        ver_str = f"OpenSSL-{major}.{minor}.{patch}"
        if (ver_str, "version") in seen:
            continue
        seen.add((ver_str, "version"))
        is_pq = (major > 3) or (major == 3 and minor >= 5)
        findings.append(CryptoFinding(
            source="binary-artifact",
            location=f"{label}:embedded-openssl",
            algorithm=ver_str,
            primitive="kem" if is_pq else "key-agree",
            nist_quantum_level=3 if is_pq else 0,
            exposure="external",
            data_ttl_years=10,
            remediation_hint=(
                "Native OpenSSL >= 3.5 supports FIPS 203 ML-KEM & FIPS 204 ML-DSA."
                if is_pq
                else f"Binary links {ver_str} which lacks native ML-KEM; rebuild against OpenSSL 3.5+."
            ),
            detector="binary-elf-scan",
            evidence=m.group(0).decode("ascii", "replace"),
        ))
        break

    # Go runtime version check
    for m in _GO_VER_RE.finditer(raw):
        minor = int(m.group(1))
        ver_str = m.group(0).decode("ascii", "replace")
        if ("go-runtime", ver_str) in seen:
            continue
        seen.add(("go-runtime", ver_str))
        if minor < 24:
            findings.append(CryptoFinding(
                source="binary-artifact",
                location=f"{label}:go-runtime",
                algorithm=f"Go-{ver_str}-NoMLKEM",
                primitive="key-agree",
                nist_quantum_level=0,
                exposure="external",
                data_ttl_years=8,
                remediation_hint=f"Compiled with {ver_str} (< Go 1.24, which added crypto/mlkem & X25519MLKEM768); rebuild with Go 1.24+.",
                detector="binary-elf-scan",
                evidence=ver_str,
            ))
        break

    for needle, alg, prim, hint in _BINARY_VULN_SYMBOLS:
        if needle in raw and (alg, prim) not in seen:
            seen.add((alg, prim))
            findings.append(CryptoFinding(
                source="binary-artifact",
                location=f"{label}:sym:{needle.decode('ascii')}",
                algorithm=alg,
                primitive=prim,
                nist_quantum_level=0,
                exposure="external",
                data_ttl_years=10,
                remediation_hint=hint,
                detector="binary-elf-scan",
                evidence=needle.decode("ascii"),
            ))

    for needle, alg, prim, lvl in _BINARY_SAFE_SYMBOLS:
        if needle in raw and (alg, prim) not in seen:
            seen.add((alg, prim))
            findings.append(CryptoFinding(
                source="binary-artifact",
                location=f"{label}:sym:{needle.decode('ascii')}",
                algorithm=alg,
                primitive=prim,
                nist_quantum_level=lvl,
                exposure="external",
                data_ttl_years=10,
                remediation_hint=f"Quantum-safe symbol {needle.decode('ascii')} present in binary.",
                detector="binary-elf-scan",
                evidence=needle.decode("ascii"),
            ))

    return findings


def scan_jar_or_zip_bytes(raw: bytes, label: str) -> list[CryptoFinding]:
    """Inspect .jar / .war / .ear / .whl archive entries for crypto manifests and bytecode symbols."""
    findings: list[CryptoFinding] = []
    seen: set[tuple[str, str]] = set()
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile:
        return findings

    with zf:
        for info in zf.infolist():
            if info.is_dir() or info.file_size > 4 * 1024 * 1024:
                continue
            name = info.filename
            if name.endswith("MANIFEST.MF"):
                data = zf.read(info)
                text = data.decode("utf-8", errors="ignore")
                bc = re.search(r"(?:Bundle-Version|Implementation-Version):\s*1\.(\d+)", text)
                if "bouncy" in text.lower() and bc and int(bc.group(1)) < 79:
                    findings.append(CryptoFinding(
                        source="jvm-archive",
                        location=f"{label}!/{name}",
                        algorithm=f"BouncyCastle-1.{bc.group(1)}",
                        primitive="kem",
                        nist_quantum_level=0,
                        exposure="internal",
                        data_ttl_years=10,
                        remediation_hint="BouncyCastle < 1.79 lacks finalized FIPS 203/204 ML-KEM/ML-DSA; upgrade to BouncyCastle >= 1.79.",
                        detector="jar-manifest-scan",
                        evidence=bc.group(0),
                    ))
            elif name.endswith((".class", ".properties", ".xml", ".json")):
                data = zf.read(info)
                for needle, alg, prim, lvl, hint in _JVM_PATTERNS:
                    if needle in data and (alg, prim) not in seen:
                        seen.add((alg, prim))
                        findings.append(CryptoFinding(
                            source="jvm-archive",
                            location=f"{label}!/{name}",
                            algorithm=alg,
                            primitive=prim,
                            nist_quantum_level=lvl,
                            exposure="internal",
                            data_ttl_years=10,
                            remediation_hint=hint,
                            detector="jar-bytecode-scan",
                            evidence=needle.decode("ascii"),
                        ))
            elif name.endswith((".so", ".dylib", ".dll")):
                findings.extend(scan_binary_bytes(zf.read(info), f"{label}!/{name}"))
    return findings


def _scan_layer_tar(layer_bytes: bytes, label: str) -> list[CryptoFinding]:
    findings: list[CryptoFinding] = []
    try:
        tf = tarfile.open(fileobj=io.BytesIO(layer_bytes), mode="r:*")
    except tarfile.TarError:
        return findings

    with tf:
        for member in tf.getmembers():
            if not member.isfile() or member.size > 6 * 1024 * 1024:
                continue
            name = member.name.lstrip("./")
            fobj = tf.extractfile(member)
            if fobj is None:
                continue
            if name in ("etc/os-release", "usr/lib/os-release"):
                data = fobj.read()
                for pat, hint in _OLD_OS_IMAGES:
                    m = pat.search(data)
                    if m:
                        findings.append(CryptoFinding(
                            source="oci-image",
                            location=f"{label}:/{name}",
                            algorithm=m.group(0).decode("ascii", "replace"),
                            primitive="key-agree",
                            nist_quantum_level=0,
                            exposure="external",
                            data_ttl_years=10,
                            remediation_hint=hint,
                            detector="oci-layer-scan",
                            evidence=m.group(0).decode("ascii", "replace"),
                        ))
            elif name.endswith((".jar", ".war", ".whl")):
                findings.extend(scan_jar_or_zip_bytes(fobj.read(), f"{label}:/{name}"))
            elif name.endswith((".so", ".so.3", ".so.1.1")) or "/bin/" in f"/{name}":
                data = fobj.read()
                if _is_native_binary(data):
                    findings.extend(scan_binary_bytes(data, f"{label}:/{name}"))
            elif name.endswith((".pem", ".crt")):
                data = fobj.read()
                if _PEM_CERT_RE.search(data):
                    findings.append(CryptoFinding(
                        source="oci-image",
                        location=f"{label}:/{name}",
                        algorithm="X509-Embedded-Cert",
                        primitive="signature",
                        nist_quantum_level=0,
                        exposure="external",
                        data_ttl_years=10,
                        remediation_hint="Embedded X.509 certificate found in container layer; verify key/signature algorithm and plan ML-DSA rotation.",
                        detector="oci-layer-scan",
                        evidence="BEGIN CERTIFICATE",
                    ))
    return findings


def scan_oci_tar_bytes(raw: bytes, label: str) -> list[CryptoFinding]:
    """Scan a Docker/OCI exported image tarball (`docker save`) across all layers."""
    findings: list[CryptoFinding] = []
    try:
        tf = tarfile.open(fileobj=io.BytesIO(raw), mode="r:*")
    except tarfile.TarError:
        return findings

    with tf:
        layer_paths: list[str] = []
        members = {m.name.lstrip("./"): m for m in tf.getmembers() if m.isfile()}
        if "manifest.json" in members:
            fobj = tf.extractfile(members["manifest.json"])
            if fobj:
                try:
                    manifests = json.loads(fobj.read().decode("utf-8", errors="replace"))
                    for entry in manifests if isinstance(manifests, list) else []:
                        for lp in entry.get("Layers") or []:
                            layer_paths.append(str(lp).lstrip("./"))
                except Exception:  # noqa: BLE001
                    pass

        if layer_paths:
            for lp in layer_paths:
                m = members.get(lp)
                if m and m.size <= 25 * 1024 * 1024:
                    fobj = tf.extractfile(m)
                    if fobj:
                        findings.extend(_scan_layer_tar(fobj.read(), f"{label}#{lp}"))
        else:
            # Direct rootfs tarball
            findings.extend(_scan_layer_tar(raw, label))
    return findings


def scan_data_at_rest_text(text: str, rel: str) -> list[CryptoFinding]:
    """Detect Data-at-Rest HNDL encryption risks in IaC, DB migrations, and messaging configs."""
    findings: list[CryptoFinding] = []
    for idx, line in enumerate(text.splitlines(), 1):
        for pat, alg, prim, lvl, ttl, hint in _DAR_RULES:
            m = pat.search(line)
            if m:
                findings.append(CryptoFinding(
                    source="data-at-rest",
                    location=f"{rel}:{idx}",
                    algorithm=alg,
                    primitive=prim,
                    nist_quantum_level=lvl,
                    exposure="data_at_rest",
                    data_ttl_years=ttl,
                    remediation_hint=hint,
                    detector="data-at-rest-scan",
                    evidence=m.group(0)[:120],
                ))
    return findings


def scan_artifact_bytes(raw: bytes, filename: str) -> dict:
    """Unified artifact scanner for OCI .tar images, .jar/.war/.whl archives, native binaries, and data-at-rest configs."""
    name = Path(filename or "artifact").name
    lower = name.lower()
    if lower.endswith((".tar", ".tar.gz", ".tgz")):
        kind = "oci-image"
        findings = scan_oci_tar_bytes(raw, name)
    elif lower.endswith((".jar", ".war", ".ear", ".whl", ".zip")):
        kind = "jvm-or-archive"
        findings = scan_jar_or_zip_bytes(raw, name)
    elif _is_native_binary(raw) or lower.endswith((".so", ".dylib", ".dll", ".exe", ".bin")):
        kind = "native-binary"
        findings = scan_binary_bytes(raw, name)
    else:
        kind = "data-at-rest-config"
        findings = scan_data_at_rest_text(raw.decode("utf-8", errors="replace"), name)

    cbom = build_cyclonedx_1_7_cbom(findings)
    schema_errors = validate_cyclonedx_cbom(cbom)
    return {
        "artifact": name,
        "artifact_kind": kind,
        "bytes_scanned": len(raw),
        "findings_count": len(findings),
        "vulnerable_count": sum(1 for f in findings if f.nist_quantum_level == 0),
        "safe_count": sum(1 for f in findings if f.nist_quantum_level > 0),
        "schema_valid": not schema_errors,
        "findings": [f.to_dict() for f in findings],
        "cbom": cbom,
    }
