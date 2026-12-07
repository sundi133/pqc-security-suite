"""MCP server: the same guarded audit tools the autonomous swarm uses, for Claude Desktop, Cursor, etc.

Flow for the MCP client (the client's model is the agent):
  start_audit -> discover -> list_findings -> probe_endpoint -> report_finding (Hunter) -> write_plan
  -> read_file / search_repo -> [configure_sandbox] -> propose_fix (repeat) -> finalize

Every tool takes `output_dir` (the audit pack); all state lives there, so the server is stateless.
"""
import json

try:  # mcp >= 2.0 (FastMCP was renamed to MCPServer)
    from mcp.server.mcpserver import MCPServer
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP as MCPServer

from src.agents.session import AuditSession, ToolError
from src.agents.swarm import SYSTEM_PROMPT

mcp = MCPServer("pqc-security-suite", instructions=SYSTEM_PROMPT)


def _call(output_dir: str, tool: str, **kwargs) -> str:
    try:
        result = AuditSession(output_dir).call(tool, kwargs)
    except ToolError as exc:
        result = {"error": str(exc)}
    return json.dumps(result, indent=1, default=str)


@mcp.tool()
def start_audit(repo_path: str, output_dir: str, allowed_hosts: list[str] | None = None,
                test_cmd: str | None = None, aws_regions: list[str] | None = None,
                k8s_namespaces: list[str] | None = None, probe_discovered_hosts: bool = False,
                allow_dependency_fetch: bool = False, require_exercised_tests: bool = False) -> str:
    """Create an audit session. allowed_hosts is the ONLY set of endpoints that may be probed: hosts, host:port or
    URLs (https://, smtp://, imap://, ldap://, postgres://, ssh://, oidc://) and *.domain wildcards.
    test_cmd verifies fixes (auto-detected, with per-project toolchain images, if omitted). allow_dependency_fetch
    lets sandbox images download dependencies at build time. The repo itself is never modified."""
    try:
        s = AuditSession.create(repo_path, output_dir, allowed_hosts=allowed_hosts, test_cmd=test_cmd,
                                aws_regions=aws_regions, k8s_namespaces=k8s_namespaces,
                                probe_discovered_hosts=probe_discovered_hosts,
                                allow_dependency_fetch=allow_dependency_fetch,
                                require_exercised_tests=require_exercised_tests)
    except ToolError as exc:
        return json.dumps({"error": str(exc)})
    return json.dumps({"output_dir": str(s.out), "run_id": s.state["run_id"], "test_cmd": s.state["test_cmd"],
                       "allowed_hosts": s.state["allowed_hosts"],
                       "targets": [t["canonical"] for t in s.state["targets"]],
                       "toolchains": [f"{t['workdir'] or '.'}:{t['kind']}" for t in s.state["toolchains"]],
                       "next": "call discover"})


@mcp.tool()
def discover(output_dir: str) -> str:
    """CARTOGRAPHER: scan code/configs/certs (+ requested KMS/K8s) and write cbom-before.json + coverage-ledger.json."""
    return _call(output_dir, "discover")


@mcp.tool()
def list_findings(output_dir: str, priority: str = "", status: str = "", offset: int = 0, limit: int = 25) -> str:
    """Page through findings by HNDL risk. priority: P0-CRITICAL|P1-HIGH|P2-MEDIUM|P3-LOW; status: open|fixed|gave_up."""
    return _call(output_dir, "list_findings", priority=priority, status=status, offset=offset, limit=limit)


@mcp.tool()
def read_file(output_dir: str, path: str, start_line: int = 1, end_line: int = 200) -> str:
    """Read a repository file (current state including accepted fixes)."""
    return _call(output_dir, "read_file", path=path, start_line=start_line, end_line=end_line)


@mcp.tool()
def search_repo(output_dir: str, pattern: str, path_glob: str = "") -> str:
    """Regex search across the repository (max 50 matches)."""
    return _call(output_dir, "search_repo", pattern=pattern, path_glob=path_glob)


@mcp.tool()
def probe_endpoint(output_dir: str, host: str, port: int = 0, origin: str = "") -> str:
    """RED-TEAMER: probe an in-scope target (host, host:port or URL: https/smtp/imap/ldap/postgres/ssh/oidc) for
    post-quantum key exchange, PQ groups, certificate chain, SSH KEX or IdP signing keys; logs transcripts."""
    return _call(output_dir, "probe_endpoint", host=host, port=port, origin=origin)


@mcp.tool()
def report_finding(output_dir: str, file_path: str, line: int, algorithm: str, primitive: str, reasoning: str,
                   exposure: str = "internal", data_ttl_years: int = 5) -> str:
    """HUNTER: report quantum-vulnerable crypto the scanner missed (runtime config, reflection, wrapper libraries).
    file:line must hold the evidence; checked, labelled agent-reported, excluded from the readiness score.
    primitive: pke|kem|key-agree|signature; exposure: external|internal|data_at_rest."""
    return _call(output_dir, "report_finding", file_path=file_path, line=line, algorithm=algorithm,
                 primitive=primitive, reasoning=reasoning, exposure=exposure, data_ttl_years=data_ttl_years)


@mcp.tool()
def configure_sandbox(output_dir: str, base_image: str, test_cmd: str, workdir: str = "",
                      setup_commands: list[str] | None = None) -> str:
    """Set the verification sandbox when auto-provisioning gave no usable test oracle: an official toolchain image
    and ONE test-runner command. Accepted only if the untouched code passes with a non-zero test count."""
    return _call(output_dir, "configure_sandbox", base_image=base_image, test_cmd=test_cmd, workdir=workdir,
                 setup_commands=setup_commands or [])


@mcp.tool()
def write_plan(output_dir: str, analyst_notes: str = "") -> str:
    """PLANNER: write REMEDIATION-PLAN.md (P0-P3 by HNDL / NIST IR 8547) with your analyst notes."""
    return _call(output_dir, "write_plan", analyst_notes=analyst_notes)


@mcp.tool()
def propose_fix(output_dir: str, finding_id: str, file_path: str, new_content: str, rationale: str) -> str:
    """SURGEON: submit the full new content of the file containing finding_id. Verified by sandboxed tests
    plus a re-scan; applied only if both pass, otherwise rolled back with reasons."""
    return _call(output_dir, "propose_fix", finding_id=finding_id, file_path=file_path,
                 new_content=new_content, rationale=rationale)


@mcp.tool()
def finalize(output_dir: str, executive_summary: str = "") -> str:
    """PROVER + REPORTER: re-scan (cbom-after), ML-DSA-sign the proof bundle, write EXECUTIVE-REPORT.md + audit-pack.zip."""
    return _call(output_dir, "finalize", executive_summary=executive_summary)


if __name__ == "__main__":
    mcp.run()
