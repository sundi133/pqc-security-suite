"""PQC *capability* blockers: toolchains and base images that cannot do ML-KEM / ML-DSA at all.

A service whose code is perfectly crypto-agile still cannot negotiate X25519MLKEM768 if it is built
with Go 1.23, runs on Java 21, or ships on a base image with OpenSSL 3.0. These findings tell the
migration team which upgrades must land *before* any crypto change can. Network appliances only see
the symptom (classical handshakes); this finds the cause in the build.

Native PQC availability used here:
  Go 1.24+          crypto/mlkem, X25519MLKEM768 on by default in crypto/tls
  Java 24+          JEP 496 (ML-KEM) / JEP 497 (ML-DSA) in the JDK
  OpenSSL 3.5+      ML-KEM, ML-DSA, SLH-DSA, X25519MLKEM768 default TLS group
                    (Debian 13 trixie, Alpine 3.22, Ubuntu 25.10+; older Debian/Ubuntu/RHEL ship 1.1/3.0-3.4)
"""
from __future__ import annotations

import re
from pathlib import Path

from src.cbom.ast_scanner import CryptoFinding

GO_MIN, JAVA_MIN, NODE_MIN = (1, 24), 24, 24
NODE_IMAGE = re.compile(r"(?:^|/)node:(\d+)(?:\b|[.-])")
OPENSSL_OLD_IMAGES = [
    # (regex on the image reference, label)
    (r"(?:^|/)(?:debian|python|node|golang|openjdk|eclipse-temurin|ruby|php|nginx|httpd|postgres|redis|rust|maven|gradle)"
     r":[^\s]*?(?:stretch|buster|bullseye|bookworm)\b", "Debian <= 12 (OpenSSL <= 3.0)"),
    (r"(?:^|/)debian:(?:9|10|11|12)\b", "Debian <= 12 (OpenSSL <= 3.0)"),
    (r"(?:^|/)ubuntu:(?:1[0-9]|2[0-4])\.\d\d\b", "Ubuntu <= 24.04 (OpenSSL <= 3.0)"),
    (r"(?:^|/)ubuntu:(?:bionic|focal|jammy|noble)\b", "Ubuntu <= 24.04 (OpenSSL <= 3.0)"),
    (r"(?:^|/)(?:centos|rockylinux|almalinux|oraclelinux)(?:/[\w-]+)?:[78]\b", "EL 7/8 (OpenSSL 1.0/1.1)"),
    (r"(?:^|/)(?:ubi[789](?:/[\w-]+)?|ubi[789]-\w+|rhel[789]/[\w-]+)\b", "RHEL UBI 7-9 (OpenSSL <= 3.2)"),
    (r"(?:^|/)amazonlinux:2\b(?!0)", "Amazon Linux 2 (OpenSSL 1.0)"),
]
ALPINE = re.compile(r"(?:^|/)alpine:3\.(\d+)\b|(?:^|/)[\w.-]+:[^\s]*-alpine3\.(\d+)\b")
TOOLCHAIN_FILENAMES = {"go.mod", "pom.xml", "build.gradle", "build.gradle.kts", ".java-version", ".tool-versions",
                       "Dockerfile", "Containerfile"}


def is_toolchain_file(path: Path) -> bool:
    n = path.name
    nl = n.lower()
    return n in TOOLCHAIN_FILENAMES or nl.startswith(("dockerfile.", "containerfile.")) or nl.endswith(".dockerfile")


def _finding(rel, line_no, alg, hint, evidence, detector) -> CryptoFinding:
    return CryptoFinding(source="toolchain", location=f"{rel}:{line_no}", algorithm=alg, primitive="key-agree",
                         nist_quantum_level=0, exposure="internal", data_ttl_years=10, remediation_hint=hint,
                         detector=detector, evidence=evidence.strip()[:200])


def scan_toolchain(text: str, rel: str, name: str) -> list[CryptoFinding]:
    out: list[CryptoFinding] = []
    lines = text.splitlines()
    for no, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith(("#", "//", "<!--")):
            continue
        if name == "go.mod":
            m = re.match(r"^(go|toolchain)\s+(?:go)?(\d+)\.(\d+)", stripped)
            if m and (int(m.group(2)), int(m.group(3))) < GO_MIN:
                out.append(_finding(rel, no, f"Go-{m.group(2)}.{m.group(3)} (no crypto/mlkem)",
                                    "Raise the go directive to 1.24+ (crypto/mlkem, X25519MLKEM768 default in crypto/tls)",
                                    line, "toolchain-go"))
        elif name in ("pom.xml", "build.gradle", "build.gradle.kts", ".java-version", ".tool-versions"):
            m = (re.search(r"<(?:maven\.compiler\.(?:release|source|target)|java\.version|release)>\s*(?:1\.)?(\d+)\s*<", line)
                 or re.search(r"(?:JavaLanguageVersion\.of|languageVersion\s*=\s*JavaLanguageVersion\.of)\(\s*(\d+)\s*\)", line)
                 or re.search(r"(?:sourceCompatibility|targetCompatibility|jvmTarget)\s*=?\s*['\"]?(?:JavaVersion\.VERSION_)?(?:1[._])?(\d+)", line)
                 or (re.match(r"^\s*(?:java\s+\S*?)?(\d+)(?:\.\d+)*\s*$", line) if name == ".java-version" else None)
                 or (re.match(r"^\s*java\s+(?:\w+-)?(\d+)", line) if name == ".tool-versions" else None))
            if m and 5 <= int(m.group(1)) < JAVA_MIN:
                out.append(_finding(rel, no, f"Java-{m.group(1)} (no JDK ML-KEM/ML-DSA)",
                                    "Move to Java 24+ (JEP 496 ML-KEM, JEP 497 ML-DSA) or add BouncyCastle PQC "
                                    "providers until the JDK upgrade lands", line, "toolchain-java"))
        else:  # Dockerfile / Containerfile
            m = re.match(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", line, re.I)
            if not m:
                continue
            image = m.group(1).lower()
            label = next((lbl for rx, lbl in OPENSSL_OLD_IMAGES if re.search(rx, image)), None)
            am = ALPINE.search(image)
            if am and int(am.group(1) or am.group(2)) < 22:
                label = f"Alpine 3.{am.group(1) or am.group(2)} (OpenSSL < 3.5)"
            if label:
                out.append(_finding(rel, no, f"BaseImage-{label.split(' (')[0].replace(' ', '')} (OpenSSL < 3.5)",
                                    f"{label}: no ML-KEM in system OpenSSL. Rebase on an OpenSSL 3.5+ image "
                                    "(Debian 13 trixie, Alpine 3.22+, Ubuntu 25.10+) so TLS can negotiate X25519MLKEM768",
                                    line, "toolchain-base-image"))
            nm = NODE_IMAGE.search(image)
            if nm and int(nm.group(1)) < NODE_MIN:
                out.append(_finding(rel, no, f"Node-{nm.group(1)} (bundled OpenSSL < 3.5)",
                                    f"Node.js {nm.group(1)} statically bundles OpenSSL 3.0 (no native ML-KEM TLS even on "
                                    "Debian 13/Alpine 3.22). Upgrade to Node.js 24+ (OpenSSL 3.5+)",
                                    line, "toolchain-node"))
    return out
