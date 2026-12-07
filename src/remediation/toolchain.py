"""Sandbox toolchain auto-provisioning: verify fixes in any language without a hand-built image.

For the project that contains a finding (nearest manifest, monorepo-aware) this picks an official toolchain
image and a test command:

  go       golang:<max(go.mod, 1.24)>              go test -count=1 -v ./...
  maven    maven:3-eclipse-temurin-25              mvn -B -o test
  gradle   gradle:jdk25 / eclipse-temurin:25-jdk   gradle|./gradlew test --offline
  node     node:<engines.node | .nvmrc | 22>       npm test
  rust     rust:1                                  cargo test --offline
  dotnet   mcr.microsoft.com/dotnet/sdk:<TFM>      dotnet test --no-restore
  python   the pqc-security-suite image (liboqs)   python -m pytest

Tests always run with --network none. Dependencies are the hard part: with --allow-dependency-fetch a derived
image is built once per manifest hash (`docker build` reading the repo from stdin, so it also works
Docker-out-of-Docker): the build step downloads dependencies and warms the compiler cache, then the source
copy is deleted and only the caches stay in the image. Without the flag the build runs with --network none,
which works for dependency-free or vendored projects, and the baseline oracle says honestly when it does not.

Minimum versions matter for PQC: Go 1.24 (crypto/mlkem, X25519MLKEM768 by default) and JDK 24+
(ML-KEM / ML-DSA in the JCA) are where the post-quantum APIs live, so fixes compile.
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import subprocess
import tarfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

from src.remediation.sandbox import DEFAULT_SANDBOX_IMAGE, SANDBOX_IGNORE_NAMES

MIN_GO = (1, 24)
JDK = 25
NODE_DEFAULT = 22
DOTNET_DEFAULT = "8.0"
MANIFEST_KIND = {"go.mod": "go", "pom.xml": "maven", "build.gradle": "gradle", "build.gradle.kts": "gradle",
                 "settings.gradle": "gradle", "settings.gradle.kts": "gradle", "package.json": "node",
                 "Cargo.toml": "rust", "pyproject.toml": "python", "requirements.txt": "python", "setup.py": "python"}
LOCKFILES = ("go.sum", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock", "packages.lock.json",
             "gradle.lockfile", "requirements.txt", "poetry.lock", "uv.lock", ".nvmrc", "global.json")


@dataclass
class Toolchain:
    kind: str
    workdir: str                  # project root relative to the repo ("" = repo root)
    base_image: str
    test_cmd: str
    prepare: list = field(default_factory=list)   # build-time commands (dependency prefetch, cache warm-up)
    env: dict = field(default_factory=dict)
    user: str = ""                # image user to switch to for `prepare` (python image runs as non-root)
    notes: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _skip(rel: Path) -> bool:
    return any(p in SANDBOX_IGNORE_NAMES or p in ("vendor", "target", "build", "dist", "bin", "obj") for p in rel.parts)


def _read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _go(root: Path, wd: str) -> Toolchain:
    text = _read(root / "go.mod")
    m = re.search(r"^go\s+(\d+)\.(\d+)", text, re.M)
    declared = (int(m.group(1)), int(m.group(2))) if m else MIN_GO
    tc = re.search(r"^toolchain\s+go(\d+)\.(\d+)", text, re.M)
    if tc:
        declared = max(declared, (int(tc.group(1)), int(tc.group(2))))
    ver = max(declared, MIN_GO)
    vendored = (root / "vendor" / "modules.txt").exists()
    online = "GOPROXY=https://proxy.golang.org,direct GOSUMDB=sum.golang.org"
    return Toolchain("go", wd, f"golang:{ver[0]}.{ver[1]}", "go test -count=1 -v ./...",
                     prepare=([] if vendored else [f"{online} go mod download"])
                     + [f"{online} go test -count=1 -run '^$' ./... >/dev/null 2>&1 || true"],
                     env={"GOFLAGS": "-mod=vendor" if vendored else "-mod=mod", "GOPROXY": "off", "GOSUMDB": "off",
                          "GOTOOLCHAIN": "local", "GOCACHE": "/opt/gocache"},
                     notes=f"go.mod declares {declared[0]}.{declared[1]}; Go >= 1.24 has crypto/mlkem")


def _jdk_declared(text: str) -> int:
    for rx in (r"<maven\.compiler\.release>\s*(\d+)", r"<maven\.compiler\.source>\s*(?:1\.)?(\d+)",
               r"<java\.version>\s*(?:1\.)?(\d+)", r"<release>\s*(\d+)\s*</release>",
               r"JavaLanguageVersion\.of\(\s*(\d+)", r"sourceCompatibility\s*=\s*(?:JavaVersion\.VERSION_)?['\"]?(?:1[._])?(\d+)",
               r"jvmTarget\s*=\s*['\"]?(?:1\.)?(\d+)"):
        m = re.search(rx, text)
        if m:
            return int(m.group(1))
    return 0


def _maven(root: Path, wd: str) -> Toolchain:
    declared = _jdk_declared(_read(root / "pom.xml"))
    jdk = max(declared, JDK)
    repo = "-Dmaven.repo.local=/opt/m2"
    return Toolchain("maven", wd, f"maven:3-eclipse-temurin-{jdk}", f"mvn -B -o {repo} test",
                     prepare=[f"mvn -B -q {repo} dependency:go-offline || true", f"mvn -B -q {repo} test || true"],
                     notes=f"declared Java {declared or '?'}; JDK {jdk} (ML-KEM / ML-DSA are in the JCA from JDK 24)")


def _gradle(root: Path, wd: str) -> Toolchain:
    text = _read(root / "build.gradle") + _read(root / "build.gradle.kts")
    declared = _jdk_declared(text)
    jdk = max(declared, JDK)
    wrapper = (root / "gradlew").exists()
    tool = "sh ./gradlew" if wrapper else "gradle"
    return Toolchain("gradle", wd, f"eclipse-temurin:{jdk}-jdk" if wrapper else f"gradle:jdk{jdk}",
                     f"{tool} test --offline --no-daemon -q",
                     prepare=[f"{tool} --no-daemon -q dependencies >/dev/null || true",
                              f"{tool} --no-daemon -q test || true"],
                     env={"GRADLE_USER_HOME": "/opt/gradle-home"},
                     notes=f"declared Java {declared or '?'}; JDK {jdk}" + (" (wrapper)" if wrapper else ""))


def _node(root: Path, wd: str) -> Toolchain:
    major = NODE_DEFAULT
    try:
        engines = (json.loads(_read(root / "package.json")).get("engines") or {}).get("node", "")
    except ValueError:
        engines = ""
    nvm = _read(root / ".nvmrc").strip()
    for spec in (nvm, engines):
        m = re.search(r"(\d+)", spec or "")
        if m and int(m.group(1)) >= 18:
            major = max(int(m.group(1)), 20)
            break
    if (root / "pnpm-lock.yaml").exists():
        install = "corepack enable && pnpm install --frozen-lockfile --ignore-scripts"
    elif (root / "yarn.lock").exists():
        install = "corepack enable && (yarn install --frozen-lockfile --ignore-scripts || yarn install --immutable)"
    elif (root / "package-lock.json").exists():
        install = "npm ci --ignore-scripts --no-audit --no-fund"
    else:
        install = "npm install --ignore-scripts --no-audit --no-fund"
    # node resolves modules by walking up from the importing file, so /node_modules serves /workspace/<anything>
    return Toolchain("node", wd, f"node:{major}", "npm test --silent",
                     prepare=[install, "mv node_modules /node_modules"],
                     env={"PATH": "/node_modules/.bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                          "COREPACK_HOME": "/opt/corepack", "CI": "true", "NODE_OPTIONS": "--no-network-family-autoselection"},
                     notes=f"node {major}; install scripts disabled; node_modules baked at /node_modules")


def _rust(root: Path, wd: str) -> Toolchain:
    return Toolchain("rust", wd, "rust:1", "cargo test --offline",
                     prepare=["cargo fetch", "cargo test --no-run || true"],
                     env={"CARGO_TARGET_DIR": "/opt/cargo-target"},
                     notes="stable Rust; dependencies fetched and pre-compiled at build time")


def _dotnet(root: Path, wd: str, proj: Path) -> Toolchain:
    tfm = re.search(r"<TargetFrameworks?>\s*net(\d+\.\d+)", _read(proj))
    ver = tfm.group(1) if tfm else DOTNET_DEFAULT
    ver = ver if ver in ("8.0", "9.0", "10.0") else ("10.0" if float(ver) > 10 else DOTNET_DEFAULT)
    return Toolchain("dotnet", wd, f"mcr.microsoft.com/dotnet/sdk:{ver}", "dotnet test --no-restore",
                     prepare=["dotnet restore", "dotnet build --no-restore || true"],
                     env={"NUGET_PACKAGES": "/opt/nuget", "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_NOLOGO": "1",
                          "DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1"},
                     notes=f"net{ver} (ML-KEM / ML-DSA APIs ship in .NET 10)")


def _python(root: Path, wd: str) -> Toolchain:
    prep = []
    if (root / "requirements.txt").exists():
        prep.append("/opt/venv/bin/pip install --no-cache-dir -r requirements.txt")
    if (root / "pyproject.toml").exists() or (root / "setup.py").exists():
        prep.append("/opt/venv/bin/pip install --no-cache-dir . || true")
    return Toolchain("python", wd, DEFAULT_SANDBOX_IMAGE, "python -m pytest -q -p no:cacheprovider", prepare=prep,
                     user="root", notes="pqc-security-suite image (liboqs + liboqs-python) plus project requirements")


def detect(repo: Path) -> list[Toolchain]:
    """Every project root in the repo, deepest first (so the nearest one wins for a file)."""
    repo = Path(repo)
    found: dict[str, Toolchain] = {}
    for p in sorted(repo.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(repo)
        if _skip(rel):
            continue
        root, wd = p.parent, rel.parent.as_posix() if rel.parent.as_posix() != "." else ""
        kind = MANIFEST_KIND.get(p.name) or ("dotnet" if p.suffix in (".csproj", ".fsproj", ".sln") else None)
        if kind is None or wd in found and found[wd].kind not in ("python", "node"):
            continue
        if kind == "node":
            try:
                if not (json.loads(_read(p)).get("scripts") or {}).get("test"):
                    continue
            except ValueError:
                continue
        builder = {"go": _go, "maven": _maven, "gradle": _gradle, "node": _node, "rust": _rust,
                   "python": _python}.get(kind)
        tc = _dotnet(root, wd, p) if kind == "dotnet" else builder(root, wd)
        # A JVM/Go/Rust/.NET build file beats a package.json or requirements.txt in the same directory.
        if wd not in found or found[wd].kind in ("python", "node") and kind not in ("python", "node"):
            found[wd] = tc
    return sorted(found.values(), key=lambda t: t.workdir)


def for_file(toolchains: list[Toolchain], rel: str) -> Toolchain | None:
    best = None
    for tc in toolchains:
        if tc.workdir == "" or rel == tc.workdir or rel.startswith(tc.workdir + "/"):
            if best is None or len(tc.workdir) > len(best.workdir):
                best = tc
    return best


def dockerfile(tc: Toolchain, setup: list[str] | None = None) -> str:
    steps = list(tc.prepare) + list(setup or [])
    lines = [f"FROM {tc.base_image}"]
    if tc.user and steps:
        lines.append(f"USER {tc.user}")
    for k, v in tc.env.items():
        if v:
            lines.append(f"ENV {k}={json.dumps(v)}")
    if steps:
        lines += ["COPY . /pqc-prefetch", f"WORKDIR /pqc-prefetch/{tc.workdir}".rstrip("/")]
        for cmd in steps:
            lines.append("RUN " + json.dumps(["sh", "-c", cmd]))
        lines += ["WORKDIR /", "RUN rm -rf /pqc-prefetch"]
    if tc.user and steps:
        lines.append("USER pqc")
    return "\n".join(lines) + "\n"


def _manifest_digest(repo: Path, tc: Toolchain) -> str:
    h = hashlib.sha256()
    root = repo / tc.workdir
    for name in sorted(set(MANIFEST_KIND) | set(LOCKFILES)):
        p = root / name
        if p.is_file():
            h.update(name.encode() + b"\0" + p.read_bytes())
    for p in sorted(root.glob("*.csproj")) + sorted(root.glob("*.sln")):
        h.update(p.name.encode() + b"\0" + p.read_bytes())
    return h.hexdigest()


def image_tag(repo: Path, tc: Toolchain, setup: list[str] | None = None, fetch: bool = False) -> str:
    d = hashlib.sha256((dockerfile(tc, setup) + str(fetch) + _manifest_digest(Path(repo), tc)).encode()).hexdigest()
    return f"pqc-sandbox-{tc.kind}:{d[:16]}"


def _context_tar(repo: Path, docker_text: str) -> bytes:
    # GNU format: BuildKit sniffs stdin for a tar header, and a leading PAX header entry is not recognised.
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for child in sorted(Path(repo).iterdir()):
            if child.name in SANDBOX_IGNORE_NAMES or child.name in ("Dockerfile", ".dockerignore"):
                continue  # the generated Dockerfile takes the root slot; a repo .dockerignore could hide manifests
            tar.add(child, arcname=child.name,
                    filter=lambda ti: None if any(p in SANDBOX_IGNORE_NAMES for p in Path(ti.name).parts) else ti)
        data = docker_text.encode()
        info = tarfile.TarInfo("Dockerfile")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def image_exists(tag: str) -> bool:
    try:
        return subprocess.run(["docker", "image", "inspect", tag], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def build_image(repo: Path, tc: Toolchain, *, fetch: bool, setup: list[str] | None = None,
                timeout: int = 1800) -> dict:
    """Build (or reuse) the derived sandbox image. With fetch=False the build itself has no network, so `prepare`
    is skipped (it would only fail) and agent setup commands run offline."""
    effective = tc if fetch else Toolchain(**{**tc.to_dict(), "prepare": []})
    text = dockerfile(effective, setup)
    tag = image_tag(repo, effective, setup, fetch)
    if not effective.prepare and not setup and not effective.env:
        return {"image": tc.base_image, "built": False, "dockerfile": text, "network_at_build": False}
    if image_exists(tag):
        return {"image": tag, "built": False, "cached": True, "dockerfile": text, "network_at_build": fetch}
    cmd = ["docker", "build", "-q", "-t", tag, "--network", "default" if fetch else "none", "-"]
    try:
        proc = subprocess.run(cmd, input=_context_tar(Path(repo), text), capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"image": None, "error": f"image build timed out after {timeout}s", "dockerfile": text}
    except OSError as exc:
        return {"image": None, "error": f"docker unavailable: {exc}", "dockerfile": text}
    if proc.returncode != 0:
        return {"image": None, "error": "image build failed:\n" + proc.stderr.decode(errors="replace")[-1500:],
                "dockerfile": text}
    return {"image": tag, "built": True, "dockerfile": text, "network_at_build": fetch}


# --------------------------------------------------------------------------- agent-supplied sandbox validation
OFFICIAL_PREFIXES = ("mcr.microsoft.com/dotnet/", "gcr.io/distroless/", "public.ecr.aws/docker/library/",
                     "docker.io/library/")
IMAGE_RX = re.compile(r"^[a-z0-9][a-z0-9._/:@-]{0,200}$")
TEST_RUNNER_RX = re.compile(
    r"^(go test|mvn|\./mvnw|sh \./mvnw|gradle|\./gradlew|sh \./gradlew|npm (run )?test|npx (jest|vitest|mocha)|"
    r"yarn (run )?test|pnpm (run )?test|node --test|cargo test|dotnet test|python3? -m (pytest|unittest)|pytest|"
    r"bundle exec rspec|rspec|make (test|check)|ctest|bazel test|sbt test|mix test|swift test|composer test|"
    r"vendor/bin/phpunit|php vendor/bin/phpunit)(\s[\w./=:@,+'^$*-]*)*$")


def image_allowed(image: str, allowlist: str = "") -> bool:
    if not IMAGE_RX.match(image) or ".." in image:
        return False
    extra = tuple(p.strip() for p in allowlist.split(",") if p.strip())
    if image.startswith(extra) or image.split(":")[0] == DEFAULT_SANDBOX_IMAGE.split(":")[0]:
        return True
    name = image.split("@")[0].split(":")[0]
    return "/" not in name or image.startswith(OFFICIAL_PREFIXES)


def test_cmd_allowed(cmd: str) -> bool:
    """Agent-supplied test commands must be a single invocation of a known test runner: no pipes, chaining,
    redirection or substitution, so the command cannot fake a passing run."""
    return bool(TEST_RUNNER_RX.match(cmd.strip())) and not re.search(r"[|;&><`]|\$\(", cmd)
