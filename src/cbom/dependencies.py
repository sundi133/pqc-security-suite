"""Crypto-library inventory from dependency manifests.

Lists every declared crypto library per ecosystem (npm, PyPI, Go modules, Maven/Gradle, Cargo, NuGet) and
classifies it:

  classical     only quantum-vulnerable public-key crypto (RSA / ECC / DH / EdDSA) -> needs a migration path
  pqc-capable   ships ML-KEM / ML-DSA (possibly from a minimum version), but defaults may still be classical
  pqc           a post-quantum library (FIPS 203/204/205 or PQ candidates)

Each entry is cross-referenced with the semantic file models: where the library is imported and whether the
scanner found crypto in those files. A classical library imported in files with *no* detected crypto is a
"hidden usage" lead: the algorithm is chosen somewhere the deterministic catalog cannot see (config, reflection,
a wrapper API not in the catalog). The agentic Hunter is pointed at exactly those files.
"""
from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Lib:
    ecosystem: str
    pattern: re.Pattern   # matched against the declared package name
    category: str         # classical | pqc-capable | pqc
    modules: tuple        # import prefixes (for usage cross-reference)
    note: str
    min_pqc: str = ""     # pqc-capable from this version on; older versions are classical


def _l(eco, name, cat, modules, note, min_pqc=""):
    return Lib(eco, re.compile(name, re.I), cat, tuple(modules.split()) if modules else (), note, min_pqc)


CATALOG = [
    # npm
    _l("npm", r"^jsonwebtoken$", "classical", "jsonwebtoken", "JWT RS*/ES*/PS* signing; no ML-DSA"),
    _l("npm", r"^jose$", "classical", "jose", "JOSE/JWT (RSA, EC, EdDSA); watch for ML-DSA (JOSE AKP) support"),
    _l("npm", r"^(@supabase/(supabase-js|auth-js)|jwks-rsa|aws-jwt-verify|express-oauth2-jwt-bearer|@auth0/|@clerk/(backend|nextjs)|firebase-admin|google-auth-library)$",
       "classical", "@supabase/supabase-js @supabase/auth-js jwks-rsa aws-jwt-verify firebase-admin google-auth-library",
       "Auth/OIDC SDK verifying classical RSA/ECDSA JWTs; track provider ML-DSA JWKS support"),
    _l("npm", r"^node-forge$", "classical", "node-forge", "RSA / X.509 / PKCS#12 in pure JS"),
    _l("npm", r"^node-rsa$", "classical", "node-rsa", "RSA encryption and signatures"),
    _l("npm", r"^elliptic$", "classical", "elliptic", "ECDSA / ECDH / EdDSA"),
    _l("npm", r"^(tweetnacl|libsodium-wrappers|sodium-native)$", "classical", "tweetnacl libsodium-wrappers sodium-native",
       "X25519 / Ed25519"),
    _l("npm", r"^@noble/(curves|ed25519|secp256k1)$", "classical", "@noble/curves @noble/ed25519 @noble/secp256k1",
       "ECC / EdDSA"),
    _l("npm", r"^openpgp$", "classical", "openpgp", "OpenPGP RSA / ECC (v6 adds PQC drafts)"),
    _l("npm", r"^(ssh2|node-ssh)$", "classical", "ssh2 node-ssh", "SSH client/server key exchange"),
    _l("npm", r"^@noble/post-quantum$", "pqc", "@noble/post-quantum", "ML-KEM / ML-DSA / SLH-DSA"),
    _l("npm", r"^(crystals-kyber|pqc-kyber|liboqs-node|@openpgp/pqc|mlkem)$", "pqc", "crystals-kyber pqc-kyber mlkem",
       "post-quantum KEM"),
    # PyPI
    _l("pypi", r"^cryptography$", "classical", "cryptography", "RSA / ECC / X25519 via hazmat (ML-KEM depends on the "
       "OpenSSL backend and version)"),
    _l("pypi", r"^pycryptodomex?$", "classical", "Crypto Cryptodome", "RSA / ECC / DSA"),
    _l("pypi", r"^(rsa|ecdsa|pynacl|pyopenssl|paramiko|asyncssh)$", "classical", "rsa ecdsa nacl OpenSSL paramiko asyncssh",
       "classical public-key crypto"),
    _l("pypi", r"^(pyjwt|python-jose|authlib|jwcrypto|joserfc)$", "classical", "jwt jose authlib jwcrypto joserfc",
       "JWT / JOSE RS*/ES* signing"),
    _l("pypi", r"^(google-auth|firebase-admin|msal)$", "classical", "google.auth firebase_admin msal",
       "Auth/OIDC SDK verifying classical RSA/ECDSA tokens"),
    _l("pypi", r"^(liboqs-python|oqs|pqcrypto|kyber-py|dilithium-py|quantcrypt|pqc)$", "pqc",
       "oqs pqcrypto kyber_py dilithium_py quantcrypt", "post-quantum KEM / signatures"),
    # Go
    _l("go", r"^github\.com/golang-jwt/jwt", "classical", "github.com/golang-jwt/jwt", "JWT RS*/ES*/EdDSA"),
    _l("go", r"^(github\.com/go-jose/go-jose|gopkg\.in/square/go-jose|github\.com/lestrrat-go/jwx)", "classical",
       "github.com/go-jose/go-jose gopkg.in/square/go-jose github.com/lestrrat-go/jwx", "JOSE / JWT"),
    _l("go", r"^github\.com/coreos/go-oidc", "classical", "github.com/coreos/go-oidc",
       "OIDC verifier (classical RSA/ECDSA/EdDSA JWKS)"),
    _l("go", r"^golang\.org/x/crypto$", "pqc-capable", "golang.org/x/crypto",
       "x/crypto/ssh offers mlkem768x25519-sha256 from v0.36; curve25519 / nacl / openpgp are classical", "0.36.0"),
    _l("go", r"^(github\.com/cloudflare/circl|github\.com/open-quantum-safe/liboqs-go|filippo\.io/mlkem768)", "pqc",
       "github.com/cloudflare/circl github.com/open-quantum-safe/liboqs-go filippo.io/mlkem768", "ML-KEM / ML-DSA / Kyber"),
    # Maven / Gradle
    _l("maven", r"^org\.bouncycastle:bc(prov|pkix|fips|util|pg)", "pqc-capable", "org.bouncycastle",
       "Bouncy Castle: FIPS 203/204/205 ML-KEM / ML-DSA / SLH-DSA from 1.79", "1.79"),
    _l("maven", r"^com\.auth0:java-jwt$", "classical", "com.auth0.jwt", "JWT RSA/ECDSA"),
    _l("maven", r"^io\.jsonwebtoken:jjwt", "classical", "io.jsonwebtoken", "JWT RS*/ES*/PS*"),
    _l("maven", r"^com\.nimbusds:nimbus-jose-jwt$", "classical", "com.nimbusds", "JOSE / JWT"),
    _l("maven", r"^com\.google\.crypto\.tink:tink", "classical", "com.google.crypto.tink",
       "Tink hybrid / signature key templates (ECIES, ECDSA, RSA)"),
    _l("maven", r"^(com\.jcraft:jsch|com\.github\.mwiede:jsch|org\.apache\.sshd:)", "classical",
       "com.jcraft.jsch org.apache.sshd", "SSH key exchange / host keys"),
    _l("maven", r"^org\.openquantumsafe:", "pqc", "org.openquantumsafe", "liboqs-java"),
    # Cargo
    _l("cargo", r"^(rsa|p256|p384|p521|k256|ed25519-dalek|x25519-dalek|ecdsa|jsonwebtoken|openssl|ring|sequoia-openpgp)$",
       "classical", "rsa p256 p384 p521 k256 ed25519_dalek x25519_dalek ecdsa jsonwebtoken openssl ring sequoia_openpgp",
       "classical public-key crypto"),
    _l("cargo", r"^(rustls|aws-lc-rs)$", "pqc-capable", "rustls aws_lc_rs",
       "X25519MLKEM768 key exchange with the aws-lc-rs provider (default in rustls 0.23.27+)", "0.23.27"),
    _l("cargo", r"^(ml-kem|ml-dsa|slh-dsa|pqcrypto.*|oqs|libcrux-ml-kem|libcrux-ml-dsa|fips203|fips204)$", "pqc",
       "ml_kem ml_dsa slh_dsa pqcrypto oqs libcrux_ml_kem libcrux_ml_dsa fips203 fips204", "post-quantum"),
    # NuGet
    _l("nuget", r"^BouncyCastle\.Cryptography$", "pqc-capable", "Org.BouncyCastle",
       "Bouncy Castle .NET: ML-KEM / ML-DSA from 2.5", "2.5.0"),
    _l("nuget", r"^Portable\.BouncyCastle$", "classical", "Org.BouncyCastle",
       "unmaintained fork without PQC: move to BouncyCastle.Cryptography 2.5+"),
    _l("nuget", r"^(System\.IdentityModel\.Tokens\.Jwt|Microsoft\.IdentityModel\.Tokens|jose-jwt|JWT)$", "classical",
       "System.IdentityModel.Tokens.Jwt Microsoft.IdentityModel.Tokens Jose JWT", "JWT RS*/ES* signing"),
    _l("nuget", r"^(SSH\.NET|Renci\.SshNet)$", "classical", "Renci.SshNet", "SSH key exchange / host keys"),
]

MANIFEST_NAMES = {"package.json", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "Cargo.toml",
                  "pyproject.toml", "Pipfile", "packages.config", "libs.versions.toml"}


def is_manifest(path: Path) -> bool:
    n = path.name
    return n in MANIFEST_NAMES or n.endswith(".csproj") or (n.startswith("requirements") and n.endswith(".txt"))


# --------------------------------------------------------------------------- parsers -> [(ecosystem, name, version)]
def _parse(rel: str, text: str) -> list[tuple[str, str, str]]:
    name = rel.rsplit("/", 1)[-1]
    out: list[tuple[str, str, str]] = []
    try:
        if name == "package.json":
            data = json.loads(text)
            for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                for k, v in (data.get(key) or {}).items():
                    out.append(("npm", k, str(v)))
        elif name.startswith("requirements") and name.endswith(".txt"):
            for line in text.splitlines():
                m = re.match(r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(?:[=~<>!]=?\s*([\w.*+-]+))?", line)
                if m and not line.lstrip().startswith(("#", "-")):
                    out.append(("pypi", m.group(1), m.group(2) or ""))
        elif name in ("pyproject.toml", "Pipfile"):
            data = tomllib.loads(text)
            deps = list((data.get("project") or {}).get("dependencies") or [])
            for group in ((data.get("project") or {}).get("optional-dependencies") or {}).values():
                deps += list(group)
            for spec in deps:
                m = re.match(r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(?:[=~<>!]=?\s*([\w.*+-]+))?", spec)
                if m:
                    out.append(("pypi", m.group(1), m.group(2) or ""))
            tables = [((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {},
                      data.get("packages") or {}, data.get("dev-packages") or {}]
            for t in tables:
                for k, v in t.items():
                    if k.lower() != "python":
                        out.append(("pypi", k, v if isinstance(v, str) else str((v or {}).get("version", ""))))
        elif name == "go.mod":
            for m in re.finditer(r"^\s*(?:require\s+)?([\w.\-]+\.[\w.\-]+/[\w./\-]+|golang\.org/x/[\w\-]+)\s+(v[\w.\-+]+)",
                                 text, re.M):
                out.append(("go", re.sub(r"/v\d+$", "", m.group(1)), m.group(2).lstrip("v")))
        elif name == "pom.xml":
            for m in re.finditer(r"<groupId>\s*([\w.\-]+)\s*</groupId>\s*<artifactId>\s*([\w.\-]+)\s*</artifactId>"
                                 r"(?:\s*<version>\s*([^<\s]+)\s*</version>)?", text):
                out.append(("maven", f"{m.group(1)}:{m.group(2)}", m.group(3) or ""))
        elif name in ("build.gradle", "build.gradle.kts", "libs.versions.toml"):
            for m in re.finditer(r"""["']([\w.\-]+):([\w.\-]+)(?::([\w.\-+]+))?["']""", text):
                out.append(("maven", f"{m.group(1)}:{m.group(2)}", m.group(3) or ""))
            for m in re.finditer(r"""module\s*=\s*["']([\w.\-]+):([\w.\-]+)["']""", text):
                out.append(("maven", f"{m.group(1)}:{m.group(2)}", ""))
        elif name == "Cargo.toml":
            data = tomllib.loads(text)
            tables = [data.get("dependencies") or {}, data.get("dev-dependencies") or {},
                      (data.get("workspace") or {}).get("dependencies") or {}]
            for t in tables:
                for k, v in t.items():
                    pkg = (v.get("package") if isinstance(v, dict) else None) or k
                    ver = v if isinstance(v, str) else str((v or {}).get("version", "")) if isinstance(v, dict) else ""
                    out.append(("cargo", pkg, ver))
        elif name.endswith(".csproj"):
            for m in re.finditer(r'<PackageReference\s+Include="([^"]+)"(?:\s+Version="([^"]+)")?', text):
                out.append(("nuget", m.group(1), m.group(2) or ""))
        elif name == "packages.config":
            for m in re.finditer(r'<package\s+id="([^"]+)"\s+version="([^"]+)"', text):
                out.append(("nuget", m.group(1), m.group(2)))
    except (ValueError, tomllib.TOMLDecodeError):
        return []
    return out


def _vtuple(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3]) or (0,)


def inventory(manifests: list[tuple[str, str]]) -> list[dict]:
    """manifests: [(rel_path, text)] -> crypto library entries."""
    libs: list[dict] = []
    seen = set()
    for rel, text in manifests:
        lines = text.splitlines()
        for eco, name, version in _parse(rel, text):
            for lib in CATALOG:
                if lib.ecosystem != eco or not lib.pattern.search(name):
                    continue
                key = (rel, eco, name)
                if key in seen:
                    break
                seen.add(key)
                category, note = lib.category, lib.note
                clean = re.sub(r"^[\^~=<>v ]+", "", version)
                if lib.min_pqc and clean and re.match(r"^\d", clean) and _vtuple(clean) < _vtuple(lib.min_pqc):
                    category = "classical"
                    note += f" (declared {clean} < {lib.min_pqc}: upgrade to get PQC)"
                line = next((i for i, ln in enumerate(lines, 1) if name.split(":")[-1] in ln), 0)
                libs.append({"ecosystem": eco, "name": name, "version": version, "category": category,
                             "manifest": f"{rel}:{line}" if line else rel, "note": note,
                             "modules": list(lib.modules)})
                break
    return libs


def cross_reference(libs: list[dict], models: dict, findings: list) -> None:
    """Annotate each library with the files that import it and whether crypto was detected there."""
    found_files = {re.sub(r":\d+$", "", f.location) for f in findings}
    for lib in libs:
        mods = [m for m in lib.get("modules", []) if m]
        importers = []
        for rel, model in models.items():
            values = list(model.imports.values()) + list(model.imports.keys())
            if any(v == m or v.startswith((m + ".", m + "/", m + "::")) for v in values for m in mods):
                importers.append(rel)
        lib["imported_by"] = sorted(importers)[:20]
        silent = [r for r in importers if r not in found_files]
        lib["imported_without_detected_crypto"] = sorted(silent)[:20]
        lib["hidden_usage_lead"] = bool(silent) and lib["category"] != "pqc"


def summarize(libs: list[dict]) -> dict:
    out = {"classical": 0, "pqc-capable": 0, "pqc": 0}
    for lib in libs:
        out[lib["category"]] = out.get(lib["category"], 0) + 1
    out["hidden_usage_leads"] = sum(1 for lib in libs if lib.get("hidden_usage_lead"))
    return out
