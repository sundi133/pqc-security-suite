"""Isolated verification of Surgeon (LLM-written) code changes.

Two isolation levels, always reported in the result and the signed proof bundle:

* ``docker``  — ephemeral container: --network none, read-only rootfs, all caps dropped,
  no-new-privileges, pids/mem/cpu limits, no credentials. The repo copy is streamed in
  as a tar over stdin, so this also works Docker-out-of-Docker (the audit container
  talking to the host daemon via a mounted socket) without host-path bind mounts.
* ``process`` — fallback when no Docker daemon is reachable: runs in a throw-away copy
  with a scrubbed environment (no API keys / cloud credentials) and a Python-level
  egress guard. This is NOT a security boundary; it is labelled as such everywhere.

The host repository is never modified; only a unified diff is returned.
"""
import difflib
import functools
import io
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

DEFAULT_SANDBOX_IMAGE = os.environ.get("PQC_SANDBOX_IMAGE", "pqc-security-suite:latest")
SANDBOX_IGNORE_NAMES = (".git", "__pycache__", ".venv", "venv", "node_modules", ".pytest_cache")
SANDBOX_IGNORE = shutil.ignore_patterns(*SANDBOX_IGNORE_NAMES)

# Environment variables safe to pass to the process sandbox. Everything else (API keys,
# AWS_*, GOOGLE_*, KUBECONFIG, tokens...) is dropped.
_PASSTHROUGH_ENV = ("PATH", "LANG", "LC_ALL", "OQS_INSTALL_PATH", "VIRTUAL_ENV", "JAVA_HOME", "GOROOT")

_NETGUARD = '''
import socket as _s
_ALLOWED = ("127.0.0.1", "::1", "localhost")
def _guard(orig):
    def connect(self, address):
        if isinstance(address, tuple) and str(address[0]) not in _ALLOWED:
            raise PermissionError("pqc-sandbox: network egress blocked to %r" % (address[0],))
        return orig(self, address)
    return connect
_s.socket.connect = _guard(_s.socket.connect)
_s.socket.connect_ex = _guard(_s.socket.connect_ex)
'''


@functools.lru_cache(maxsize=1)
def docker_available() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"],
                              capture_output=True, timeout=10).returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False


def make_patch(rel_path: str, before: str, after: str) -> str:
    """Unified diff that `git apply` / `patch -p1` accept, including missing trailing newlines."""
    def lines(text):
        out = text.splitlines(keepends=True)
        if out and not out[-1].endswith("\n"):
            out[-1] += "\n\\ No newline at end of file\n"
        return out
    from_file = f"a/{rel_path}" if before else "/dev/null"
    return "".join(difflib.unified_diff(lines(before), lines(after), fromfile=from_file, tofile=f"b/{rel_path}"))


def _tar_directory(path: Path) -> bytes:
    """Tar the directory's *children* (no "." entry, which would make the extracting tar try to
    chmod/utime the sandbox's own /workspace mount point and fail)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for child in sorted(path.iterdir()):
            tar.add(child, arcname=child.name)
    return buf.getvalue()


# After the test command, sum JUnit XML reports (Maven surefire, Gradle, many JS reporters) so frameworks that print
# no counts (mvn -q, gradle) still give the oracle a test count. The exit code of the test command is preserved.
JUNIT_SUMMARY = (
    'rc=$?; find . \\( -path "*/surefire-reports/TEST-*.xml" -o -path "*/failsafe-reports/TEST-*.xml" '
    '-o -path "*/test-results/*/TEST-*.xml" -o -name "junit*.xml" \\) 2>/dev/null '
    '| while read -r f; do grep -o "<testsuite [^>]*" "$f" | grep -o " tests=\\"[0-9]*\\"" | head -1; done '
    '| tr -dc "0-9\\n" | awk "{s+=\\$1} END {print \\"PQC-JUNIT tests=\\" s+0}"; exit $rc')

_COUNTERS = [
    # (regex, how to combine groups) — totals per framework; summed across modules / packages
    (re.compile(r"^PQC-JUNIT tests=(\d+)$", re.M), "junit"),
    (re.compile(r"^(?:=+ )?((?:\d+ \w+(?:, )?)*\d+ (?:passed|failed|errors?|xfailed|xpassed)[^\n]*?) in [\d.]+s", re.M), "pytest"),
    (re.compile(r"^--- (?:PASS|FAIL): ", re.M), "go"),
    (re.compile(r"^Tests:\s+.*?(\d+) total", re.M), "jest"),
    (re.compile(r"^\s*Tests\s+.*\((\d+)\)", re.M), "vitest"),
    (re.compile(r"^\s*(\d+) (?:passing|failing)", re.M), "mocha"),
    (re.compile(r"^[#ℹ] tests (\d+)", re.M), "node"),
    (re.compile(r"Tests run: (\d+), Failures: \d+, Errors: \d+, Skipped: \d+(?!.*in )", re.M), "maven"),
    (re.compile(r"^test result: \w+\. (\d+) passed; (\d+) failed", re.M), "cargo"),
    (re.compile(r"Total:\s+(\d+)|total: (\d+), failed", re.M), "dotnet"),
    (re.compile(r"^(\d+) examples?, \d+ failures?", re.M), "rspec"),
    (re.compile(r"^Ran (\d+) tests? in", re.M), "unittest"),
]


def count_tests(output: str) -> int | None:
    """Number of tests a run executed, from runner output; None if no known format was recognised.
    0 means a runner reported that nothing ran (the oracle treats that as 'no tests')."""
    best = None
    for rx, kind in _COUNTERS:
        hits = list(rx.finditer(output))
        if not hits:
            continue
        if kind == "go":
            n = len(hits)
        elif kind == "pytest":
            n = sum(int(x) for x in re.findall(r"(\d+) (?:passed|failed|errors?|xfailed|xpassed)", hits[-1].group(1)))
        elif kind == "maven":
            n = max(int(h.group(1)) for h in hits)  # the reactor summary repeats per module; take the largest
        elif kind in ("cargo",):
            n = sum(int(h.group(1)) + int(h.group(2)) for h in hits)
        elif kind == "dotnet":
            n = sum(int(h.group(1) or h.group(2)) for h in hits)
        elif kind == "mocha":
            n = sum(int(h.group(1)) for h in hits)
        else:
            n = sum(int(h.group(1)) for h in hits) if kind != "junit" else int(hits[-1].group(1))
        if kind == "junit" and n == 0:
            continue  # no XML reports: fall through to the console formats
        best = n if best is None else max(best, n)
    if best is None and re.search(r"no tests ran|no tests to run|\[no test files\]|0 tests", output):
        return 0
    return best


def run_isolated_surgeon_verification(
    repo_dir: str,
    rel_filepath: str | None,
    new_content: str = "",
    test_cmd: str = "pytest -q",
    docker_image: str | None = None,
    use_docker: bool = True,
    timeout: int = 90,
    workdir: str = "",
    env: dict | None = None,
    read_only: bool = True,
    memory: str = "1g",
    cpus: str = "1.0",
) -> dict:
    """
    Executes Surgeon code edits and test verification inside an ephemeral,
    network-disabled (--network none), zero-credential Docker container.
    Never modifies the host repo; returns only the verified unified diff.

    rel_filepath=None runs the tests on the unmodified copy (the oracle baseline). `workdir` is the project
    root inside the repo (monorepos); toolchain images get a writable root filesystem (compilers write caches)
    but keep every other restriction.
    """
    docker_image = docker_image or DEFAULT_SANDBOX_IMAGE
    with tempfile.TemporaryDirectory(prefix="pqc-sandbox-") as tmpdir:
        sandbox_repo = Path(tmpdir) / "repo"
        shutil.copytree(repo_dir, sandbox_repo, ignore=SANDBOX_IGNORE, symlinks=True)

        diff = ""
        if rel_filepath is not None:
            target_file = (sandbox_repo / rel_filepath).resolve()
            # The Surgeon (an LLM) controls rel_filepath: never let it escape the sandbox copy.
            if not target_file.is_relative_to(sandbox_repo.resolve()):
                raise ValueError(f"rel_filepath escapes the repository: {rel_filepath!r}")
            original_content = target_file.read_text(encoding="utf-8") if target_file.exists() else ""
            target_file.parent.mkdir(parents=True, exist_ok=True)
            target_file.write_text(new_content, encoding="utf-8")
            diff = make_patch(rel_filepath, original_content, new_content)
        workdir = workdir.strip("/")
        if workdir and not (sandbox_repo / workdir).resolve().is_relative_to(sandbox_repo.resolve()):
            raise ValueError(f"workdir escapes the repository: {workdir!r}")
        wrapped = 'eval "$1"; ' + JUNIT_SUMMARY

        isolation = "docker" if (use_docker and docker_available()) else "process"
        if isolation == "docker":
            cmd = [
                "docker", "run", "--rm", "-i",
                "--network", "none",
                "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges",
                *(["--read-only"] if read_only else []),
                "--tmpfs", "/tmp:rw,exec,size=1g",
                "--tmpfs", "/workspace:rw,exec,size=4g,mode=1777",
                "--pids-limit", "512",
                "--memory", memory,
                "--cpus", cpus,
                "-e", "HOME=/tmp",
                "-e", "PYTHONDONTWRITEBYTECODE=1",
                "-e", "PYTHONPATH=/workspace",
                *[a for k, v in (env or {}).items() for a in ("-e", f"{k}={v}")],
                "-w", "/workspace/" + workdir if workdir else "/workspace",
                docker_image,
                "sh", "-c",
                'tar -xf - -C /workspace -m --no-same-owner || { echo "pqc-sandbox: repo extraction failed" >&2; exit 125; }; '
                + (f'cd "/workspace/{workdir}" || exit 125; ' if workdir else "") + wrapped,
                "pqc-sandbox", test_cmd,
            ]
            run_kwargs = {"input": _tar_directory(sandbox_repo)}
        else:
            guard_dir = Path(tmpdir) / "netguard"
            guard_dir.mkdir()
            (guard_dir / "sitecustomize.py").write_text(_NETGUARD)
            penv = {k: os.environ[k] for k in _PASSTHROUGH_ENV if k in os.environ}
            penv.update({
                "HOME": tmpdir,
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONPATH": f"{guard_dir}{os.pathsep}{sandbox_repo}",
                "PQC_SANDBOX": "process",
            })
            cmd = ["sh", "-c", wrapped, "pqc-sandbox", test_cmd]
            run_kwargs = {"cwd": str(sandbox_repo / workdir), "env": penv, "stdin": subprocess.DEVNULL}

        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=timeout, **run_kwargs)
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            return {
                "verified": False,
                "isolated_docker": isolation == "docker",
                "isolation": isolation,
                "returncode": None,
                "tests": None,
                "diff": "",
                "stdout": out[-1000:],
                "stderr": f"Sandbox timed out after {timeout}s",
            }

        stdout = proc.stdout.decode(errors="replace")
        stderr = proc.stderr.decode(errors="replace")
        return {
            "verified": proc.returncode == 0,
            "isolated_docker": isolation == "docker",
            "isolation": isolation,
            "returncode": proc.returncode,
            "tests": count_tests(stdout + "\n" + stderr),
            "diff": diff if proc.returncode == 0 else "",
            "stdout": "\n".join(ln for ln in stdout.splitlines() if not ln.startswith("PQC-JUNIT"))[-1500:],
            "stderr": stderr[-1500:],
        }
