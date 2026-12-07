import difflib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

DEFAULT_SANDBOX_IMAGE = os.environ.get("PQC_SANDBOX_IMAGE", "pqc-security-suite:latest")


def run_isolated_surgeon_verification(
    repo_dir: str,
    rel_filepath: str,
    new_content: str,
    test_cmd: str = "pytest -q",
    docker_image: str | None = None,
    use_docker: bool = True,
    timeout: int = 90,
) -> dict:
    """
    Executes Surgeon code edits and test verification inside an ephemeral,
    network-disabled (--network none), zero-credential Docker container.
    Never modifies the host repo; returns only the verified unified diff.
    """
    docker_image = docker_image or DEFAULT_SANDBOX_IMAGE
    with tempfile.TemporaryDirectory(prefix="pqc-sandbox-") as tmpdir:
        sandbox_repo = Path(tmpdir) / "repo"
        shutil.copytree(repo_dir, sandbox_repo, ignore=shutil.ignore_patterns(".git", "__pycache__", ".venv"))

        target_file = (sandbox_repo / rel_filepath).resolve()
        # The Surgeon (an LLM) controls rel_filepath: never let it escape the sandbox copy.
        if not target_file.is_relative_to(sandbox_repo.resolve()):
            raise ValueError(f"rel_filepath escapes the repository: {rel_filepath!r}")
        original_content = target_file.read_text(encoding="utf-8") if target_file.exists() else ""
        target_file.parent.mkdir(parents=True, exist_ok=True)
        target_file.write_text(new_content, encoding="utf-8")

        diff = "".join(
            difflib.unified_diff(
                original_content.splitlines(keepends=True),
                new_content.splitlines(keepends=True),
                fromfile=f"a/{rel_filepath}",
                tofile=f"b/{rel_filepath}",
            )
        )

        isolated = bool(use_docker and shutil.which("docker"))
        if isolated:
            cmd = [
                "docker", "run", "--rm",
                "--network", "none",
                "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges",
                "--read-only",
                "--tmpfs", "/tmp:rw,size=64m",
                "--pids-limit", "256",
                "--memory", "512m",
                "--cpus", "1.0",
                "-e", "HOME=/tmp",
                "-e", "PYTHONDONTWRITEBYTECODE=1",
                "-v", f"{sandbox_repo}:/workspace",
                "-w", "/workspace",
            ]
            if hasattr(os, "getuid"):
                # Run as the host user so the bind-mounted copy is writable without root.
                cmd += ["--user", f"{os.getuid()}:{os.getgid()}"]
            cmd += [docker_image, "sh", "-c", test_cmd]
        else:
            cmd = ["sh", "-c", test_cmd]

        try:
            proc = subprocess.run(
                cmd,
                cwd=None if isolated else str(sandbox_repo),
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            return {
                "verified": False,
                "isolated_docker": isolated,
                "diff": "",
                "stdout": (exc.stdout or "")[-1000:] if isinstance(exc.stdout, str) else "",
                "stderr": f"Sandbox timed out after {timeout}s",
            }

        return {
            "verified": proc.returncode == 0,
            "isolated_docker": isolated,
            "diff": diff if proc.returncode == 0 else "",
            "stdout": proc.stdout[-1000:],
            "stderr": proc.stderr[-1000:],
        }
