import json
from pathlib import Path

try:  # mcp >= 2.0 (FastMCP was renamed to MCPServer)
    from mcp.server.mcpserver import MCPServer
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP as MCPServer

from src.cbom.ast_scanner import scan_directory_ast
from src.cbom.risk_and_bom import build_cyclonedx_1_7_cbom
from src.redteam.tls_probe import probe_endpoint_pqc
from src.remediation.sandbox import run_isolated_surgeon_verification
from src.agents.plan_prove_report import (
    generate_remediation_plan,
    generate_signed_proof_bundle,
    generate_executive_report,
)

mcp = MCPServer("pqc-security-suite")


@mcp.tool()
def cartographer_scan_and_cbom(repo_path: str) -> str:
    """AST-scan a repository and return a CycloneDX 1.7 CBOM with HNDL risk scores."""
    findings = scan_directory_ast(repo_path)
    return json.dumps(build_cyclonedx_1_7_cbom(findings), indent=2)


@mcp.tool()
def redteamer_probe_endpoint(host: str, port: int = 443) -> str:
    """Actively probe a live TLS endpoint for hybrid X25519MLKEM768, classical fallback, and MTU drops."""
    return json.dumps(probe_endpoint_pqc(host, port), indent=2)


@mcp.tool()
def planner_generate_plan(cbom_json: str) -> str:
    """Generate a prioritized REMEDIATION-PLAN.md mapped to NIST IR 8547 and EO 14412."""
    return generate_remediation_plan(json.loads(cbom_json))


@mcp.tool()
def surgeon_verify_in_sandbox(repo_dir: str, rel_filepath: str, new_content: str, test_cmd: str = "pytest -q") -> str:
    """
    Safely test a refactored file inside an isolated, network-disabled Docker sandbox.
    Returns only the verified unified diff if all tests pass.
    """
    res = run_isolated_surgeon_verification(repo_dir, rel_filepath, new_content, test_cmd=test_cmd)
    return json.dumps(res, indent=2)


@mcp.tool()
def prover_and_reporter_export(cbom_before_json: str, cbom_after_json: str, diffs_json: str, output_dir: str = "audit-pack") -> str:
    """Sign the proof bundle with ML-DSA-65 and generate EXECUTIVE-REPORT.md."""
    cb_b = json.loads(cbom_before_json)
    cb_a = json.loads(cbom_after_json)
    diffs = json.loads(diffs_json)
    proof = generate_signed_proof_bundle(cb_b, cb_a, diffs, {"scope": "code_ast"}, output_dir=output_dir)
    report = generate_executive_report(cb_b, cb_a, proof)
    Path(output_dir, "EXECUTIVE-REPORT.md").write_text(report, encoding="utf-8")
    return json.dumps({"proof": proof, "executive_report": report}, indent=2)


if __name__ == "__main__":
    mcp.run()
