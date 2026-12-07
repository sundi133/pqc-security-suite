"""End-to-end tests for the agentic audit: Cartographer → Red-Teamer → Planner → Surgeon → Prover → Reporter."""
import json
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

from src.agents import swarm
from src.agents.artifacts import verify_audit_pack
from src.agents.session import AuditSession
from src.agents.swarm import GeminiAgent, ScriptedAgent, run_audit
from src.agents.tooling import session_tools
from src.cbom.ast_scanner import CryptoFinding
from src.cbom.repo_scanner import scan_repository
from src.cbom.risk_and_bom import score_hndl_risk
from src.redteam import tls_probe

VULN_PY = '''from cryptography.hazmat.primitives.asymmetric import rsa


def make_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)
'''
GOOD_FIX = '''import oqs


def make_key():
    with oqs.KeyEncapsulation("ML-KEM-768") as kem:
        return kem.generate_keypair()
'''
BREAKING_FIX = '''def make_key():
    return None
'''
COSMETIC_FIX = '''from cryptography.hazmat.primitives.asymmetric import rsa


def make_key():
    # TODO: migrate to ML-KEM
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)
'''
TEST_PY = '''from app.crypto import make_key


def test_make_key():
    assert make_key() is not None
'''


def _cert_pem() -> bytes:
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "svc.example.test")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + timedelta(days=365)).sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM)


@pytest.fixture
def customer_repo(tmp_path) -> Path:
    repo = tmp_path / "customer-repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("")
    (repo / "app" / "crypto.py").write_text(VULN_PY)
    (repo / "tests").mkdir()
    (repo / "tests" / "test_crypto.py").write_text(TEST_PY)
    (repo / "pytest.ini").write_text("[pytest]\n")
    (repo / "svc").mkdir()
    (repo / "svc" / "Keys.java").write_text(
        'class Keys {\n  KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n'
        '  // KeyPairGenerator.getInstance("EC");  commented out, must be ignored\n'
        '  Signature s = Signature.getInstance("SHA256withECDSA");\n}\n')
    (repo / "svc" / "kex.go").write_text("package svc\n\nfunc k() { ecdh.P256() ; rsa.GenerateKey(rand.Reader, 2048) }\n")
    (repo / "web").mkdir()
    (repo / "web" / "auth.ts").write_text("jwt.sign(payload, key, { algorithm: 'RS256' });\ncrypto.createECDH('prime256v1');\n")
    (repo / "deploy").mkdir()
    (repo / "deploy" / "nginx.conf").write_text("server {\n  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ecdh_curve X25519:prime256v1;\n}\n")
    (repo / "deploy" / "ok-nginx.conf").write_text("server {\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n")
    (repo / "deploy" / "kms.tf").write_text('resource "aws_kms_key" "k" {\n  customer_master_key_spec = "RSA_4096"\n}\n')
    (repo / "certs").mkdir()
    (repo / "certs" / "server.crt").write_bytes(_cert_pem())
    (repo / "node_modules" / "dep").mkdir(parents=True)
    (repo / "node_modules" / "dep" / "index.js").write_text("crypto.generateKeyPairSync('rsa', {})")
    (repo / "README.md").write_text("# demo\n")
    return repo


# --------------------------------------------------------------------------- Cartographer
def test_polyglot_discovery_and_coverage_ledger(customer_repo):
    findings, ledger = scan_repository(customer_repo)
    got = {(f.location.split(":")[0], f.algorithm) for f in findings}
    expected = {
        ("app/crypto.py", "RSA"),
        ("svc/Keys.java", "RSA"),
        ("svc/Keys.java", "SHA256withECDSA"),
        ("svc/kex.go", "ECDH-P256"),
        ("svc/kex.go", "RSA"),
        ("web/auth.ts", "JWT-RS256"),
        ("web/auth.ts", "ECDH"),
        ("deploy/nginx.conf", "TLS-groups:X25519:prime256v1"),
        ("deploy/kms.tf", "AWS-KMS-RSA_4096"),
        ("certs/server.crt", "RSA-2048"),
    }
    assert expected <= got, expected - got
    assert not any("ok-nginx" in f.location for f in findings), "hybrid ML-KEM config must not be flagged"
    assert not any("node_modules" in f.location for f in findings)
    assert not any(f.algorithm == "EC" for f in findings), "commented-out code must be ignored"
    assert "node_modules" in ledger["not_scanned"]["excluded_directories"]
    assert ledger["not_scanned"]["unsupported_extensions"].get(".md") == 1
    assert {"python", "jvm", "go", "javascript", "config", "certificate"} <= set(ledger["files_scanned_by_language"])
    java = next(f for f in findings if f.algorithm == "SHA256withECDSA")
    assert java.evidence.startswith("Signature s = Signature.getInstance") and java.detector == "java-signature"


@pytest.mark.parametrize("primitive,exposure,ttl,expected", [
    ("signature", "internal", 1, "P3-LOW"),
    ("signature", "external", 3, "P2-MEDIUM"),
    ("key-agree", "external", 10, "P0-CRITICAL"),
])
def test_hndl_signatures_rank_below_key_establishment(primitive, exposure, ttl, expected):
    assert score_hndl_risk(CryptoFinding("code", "x:1", "X", primitive, 0, exposure, ttl))["priority"] == expected


# --------------------------------------------------------------------------- Red-Teamer
def _fake_openssl(table):
    def fake(cmd, **_kw):
        target = cmd[cmd.index("-connect") + 1]
        group = cmd[cmd.index("-groups") + 1]
        grp = table[(target, group)]
        out = f"Negotiated TLS1.3 group: {grp}\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n" if grp else \
              "New, (NONE), Cipher is (NONE)\n"
        return subprocess.CompletedProcess(cmd, 0 if grp else 1, stdout=out, stderr="")
    return fake


def test_origin_gap_detected(monkeypatch):
    monkeypatch.setattr(tls_probe.subprocess, "run", _fake_openssl({
        ("cdn.example.test:443", "X25519MLKEM768"): "X25519MLKEM768",
        ("cdn.example.test:443", "X25519"): "X25519",
        ("10.0.0.5:8443", "X25519MLKEM768"): None,
    }))
    res = tls_probe.probe_endpoint_pqc("cdn.example.test", 443, origin="10.0.0.5:8443", include_transcripts=True)
    assert res["verdict"] == "ORIGIN_GAP"
    assert "-servername cdn.example.test" in res["origin_probe"]["command"]
    assert "Negotiated TLS1.3 group" in res["pqc_probe"]["transcript"]


# --------------------------------------------------------------------------- full agentic run
def _script(fid: str, extra=()):
    return [
        ("discover", {}),
        ("list_findings", {"priority": "P0-CRITICAL"}),
        ("probe_endpoint", {"host": "api.example.test"}),
        ("probe_endpoint", {"host": "evil.example.org"}),
        ("write_plan", {"analyst_notes": "KMS key needs rotation."}),
        ("read_file", {"path": "app/crypto.py"}),
        ("read_file", {"path": "../../etc/passwd"}),
        ("propose_fix", {"finding_id": fid, "file_path": "tests/test_crypto.py", "new_content": "x", "rationale": "cheat"}),
        ("propose_fix", {"finding_id": fid, "file_path": "app/crypto.py", "new_content": BREAKING_FIX, "rationale": "a"}),
        ("propose_fix", {"finding_id": fid, "file_path": "app/crypto.py", "new_content": COSMETIC_FIX, "rationale": "b"}),
        ("propose_fix", {"finding_id": fid, "file_path": "app/crypto.py", "new_content": GOOD_FIX, "rationale": "ML-KEM-768"}),
        *extra,
        ("finalize", {"executive_summary": "One P1 fix verified."}),
    ]


def _python_finding_id(repo: Path) -> str:
    from src.cbom.risk_and_bom import build_cyclonedx_1_7_cbom

    cbom = build_cyclonedx_1_7_cbom(scan_repository(repo)[0])
    return next(c["bom-ref"] for c in cbom["components"]
                if any(p["value"] == "app/crypto.py:5" for p in c["properties"]))


@pytest.fixture
def fake_probe(monkeypatch):
    calls = []

    def fake(host, port=443, origin=None, include_transcripts=False):
        calls.append(host)
        return {"target": f"{host}:{port}", "verdict": "CLASSICAL_ONLY_FALLBACK", "remediation": "upgrade",
                "pqc_probe": {"negotiated_group": "NONE", "transcript": "..."}, "classical_probe": {}}
    monkeypatch.setattr("src.agents.session.probe_endpoint_pqc", fake)
    return calls


def test_full_agentic_audit_pipeline(customer_repo, tmp_path, fake_probe):
    original = (customer_repo / "app" / "crypto.py").read_text()
    fid = _python_finding_id(customer_repo)
    out = tmp_path / "audit"
    agent = ScriptedAgent(_script(fid))
    res = run_audit(str(customer_repo), str(out), ["api.example.test"], agent=agent, use_docker=False)
    r = agent_results = res["agent"]["results"]

    # Red-team scope guardrail
    assert fake_probe == ["api.example.test"]
    assert "not in the authorized scope" in r[3]["error"]
    # Path traversal and test-file guardrails
    assert "escapes the repository" in r[6]["error"]
    assert "Editing test files is not allowed" in r[7]["error"]
    # Surgeon: tests fail -> rolled back; cosmetic change -> re-scan rejects; real fix -> accepted
    assert r[8]["status"] == "rejected_rolled_back" and "tests failed" in r[8]["reasons"][0]
    assert r[9]["status"] == "rejected_rolled_back" and "re-scan still finds RSA" in r[9]["reasons"][0]
    assert r[10]["status"] == "verified_applied", r[10]
    assert agent_results[10]["isolation"] == "process"

    # Target repo is never modified
    assert (customer_repo / "app" / "crypto.py").read_text() == original

    files = {p.name for p in out.iterdir()}
    for name in ("cbom-before.json", "cbom-after.json", "coverage-ledger.json", "endpoint-transcripts.json",
                 "REMEDIATION-PLAN.md", "EXECUTIVE-REPORT.md", "proof-bundle.json", "proof-bundle.sig",
                 "agent-trace.jsonl", "remediation.patch", "audit-pack.zip"):
        assert name in files, name

    before = json.loads((out / "cbom-before.json").read_text())
    after = json.loads((out / "cbom-after.json").read_text())
    assert len(after["components"]) == len(before["components"]) - 1  # real re-scan, not model-supplied

    plan = (out / "REMEDIATION-PLAN.md").read_text()
    assert "Phase 4 — P3-LOW" in plan and "✅ fixed" in plan and "KMS key needs rotation." in plan
    assert "api.example.test:443" in plan and "Coverage gaps" in plan

    bundle = json.loads((out / "proof-bundle.json").read_text())
    assert bundle["surgeon"]["verified_patches"] == 1 and bundle["surgeon"]["rejected_attempts"] == 2
    assert bundle["readiness"]["risk_reduction_pct"] > 0
    assert bundle["signer"]["algorithm"] == "ML-DSA-65"

    trace = [json.loads(line) for line in (out / "agent-trace.jsonl").read_text().splitlines()]
    assert [t["tool"] for t in trace if t["tool"] == "propose_fix"] == ["propose_fix"] * 4
    assert all(len(str(t.get("args", {}).get("new_content", ""))) <= 300 for t in trace)

    assert verify_audit_pack(str(out))["valid"] is True
    with zipfile.ZipFile(out / "audit-pack.zip") as z:
        names = set(z.namelist())
    assert {"proof-bundle.sig", "cbom-after.json", "REMEDIATION-PLAN.md"} <= names
    assert not any(n.startswith("workspace/") for n in names)

    report = (out / "EXECUTIVE-REPORT.md").read_text()
    assert "One P1 fix verified." in report and "process" in report

    # After finalize the session is sealed
    sess = AuditSession(out)
    assert "already finalized" in sess.call("propose_fix", {"finding_id": fid, "file_path": "app/crypto.py",
                                                            "new_content": GOOD_FIX, "rationale": "x"})["error"]


@pytest.mark.skipif(not shutil.which("git"), reason="git not installed")
def test_remediation_patch_applies_with_git(customer_repo, tmp_path, fake_probe):
    fid = _python_finding_id(customer_repo)
    out = tmp_path / "audit"
    run_audit(str(customer_repo), str(out), [], agent=ScriptedAgent(_script(fid)), use_docker=False)
    subprocess.run(["git", "init", "-q"], cwd=customer_repo, check=True)
    subprocess.run(["git", "apply", str(out / "remediation.patch")], cwd=customer_repo, check=True)
    assert (customer_repo / "app" / "crypto.py").read_text() == GOOD_FIX


def test_tampering_and_wrong_identity_detected(customer_repo, tmp_path, fake_probe):
    out = tmp_path / "audit"
    key = tmp_path / "keys" / "prover.key"
    run_audit(str(customer_repo), str(out), [], agent=ScriptedAgent([("discover", {}), ("finalize", {})]),
              use_docker=False, signing_key=str(key))
    pinned = (tmp_path / "keys" / "prover.key.pub").read_text()
    assert oct(key.stat().st_mode & 0o777) == "0o600"
    assert verify_audit_pack(str(out), pinned)["valid"] is True

    # Same persistent key on the next run → same identity
    out2 = tmp_path / "audit2"
    run_audit(str(customer_repo), str(out2), [], agent=ScriptedAgent([("finalize", {})]),
              use_docker=False, signing_key=str(key))
    assert verify_audit_pack(str(out2), pinned)["valid"] is True

    from src.agents.artifacts import load_or_create_signing_key
    other_pk, _, _ = load_or_create_signing_key(None, "ML-DSA-65")
    assert verify_audit_pack(str(out), other_pk.hex())["valid"] is False

    (out / "REMEDIATION-PLAN.md").write_text("# nothing to see here\n")
    res = verify_audit_pack(str(out), pinned)
    assert res["valid"] is False and "artifact modified: REMEDIATION-PLAN.md" in res["problems"]


def test_runner_finalizes_when_agent_stops_early(customer_repo, tmp_path, fake_probe):
    out = tmp_path / "audit"
    res = run_audit(str(customer_repo), str(out), [], agent=ScriptedAgent([("discover", {})]), use_docker=False)
    assert res["finalize"]["status"] == "finalized"
    assert "Finalized by the runner" in (out / "EXECUTIVE-REPORT.md").read_text()


def test_runner_finalizes_when_model_api_fails(customer_repo, tmp_path):
    class Boom:
        model = "broken"

        def run(self, *a, **k):
            raise ConnectionError("model API unreachable")

    out = tmp_path / "audit"
    res = run_audit(str(customer_repo), str(out), [], agent=Boom(), use_docker=False)
    assert res["agent"]["error"].startswith("ConnectionError")
    assert verify_audit_pack(str(out))["valid"] is True


def test_output_dir_inside_repo_rejected(customer_repo):
    from src.agents.session import ToolError

    with pytest.raises(ToolError, match="outside the target repository"):
        AuditSession.create(customer_repo, customer_repo / "audit-pack")


# --------------------------------------------------------------------------- Gemini loop (real SDK types, fake transport)
def test_gemini_agent_manual_function_calling_loop(customer_repo, tmp_path, fake_probe):
    from google.genai import types

    def resp_call(name, args):
        return types.GenerateContentResponse(candidates=[types.Candidate(content=types.Content(
            role="model", parts=[types.Part(function_call=types.FunctionCall(name=name, args=args, id=f"id-{name}"))]))])

    script = iter([
        resp_call("discover", {}),
        resp_call("probe_endpoint", {"host": "api.example.test"}),
        types.GenerateContentResponse(candidates=[types.Candidate(content=types.Content(
            role="model", parts=[types.Part.from_text(text="All done.")]))]),
        resp_call("finalize", {"executive_summary": "Gemini finished after a nudge."}),
    ])
    seen = []

    class FakeModels:
        def generate_content(self, model, contents, config):
            seen.append((model, list(contents), config))
            return next(script)

    class FakeClient:
        models = FakeModels()

    out = tmp_path / "audit"
    agent = GeminiAgent(model="gemini-test", client=FakeClient(), max_steps=10)
    res = run_audit(str(customer_repo), str(out), ["api.example.test"], agent=agent, use_docker=False)

    assert res["finalize"] is None, "agent finalized itself after being nudged"
    assert res["agent"]["tool_calls"] == 3
    model, contents, config = seen[1]
    assert config.automatic_function_calling.disable is True
    tool_names = {t.__name__ for t in config.tools}
    assert tool_names == set(AuditSession.TOOLS)
    fr = contents[-1].parts[0].function_response
    assert fr.name == "discover" and fr.id == "id-discover" and "crypto assets" in fr.response["result"]["summary"]
    nudge = seen[3][1][-1].parts[0].text
    assert "not finalized" in nudge
    assert "Gemini finished after a nudge." in (out / "EXECUTIVE-REPORT.md").read_text()
    assert json.loads((out / "proof-bundle.json").read_text())["agent"]["model"] == "gemini-test"


def test_gemini_tool_declarations_build_from_session_tools(customer_repo, tmp_path):
    from google.genai import types

    out = tmp_path / "audit"
    s = AuditSession.create(customer_repo, out)

    class FakeApiClient:
        vertexai = False

    for fn in session_tools(lambda: s):
        decl = types.FunctionDeclaration.from_callable(client=FakeApiClient(), callable=fn)
        assert decl.name == fn.__name__ and decl.description
    pf = next(f for f in session_tools(lambda: s) if f.__name__ == "propose_fix")
    decl = types.FunctionDeclaration.from_callable(client=FakeApiClient(), callable=pf)
    assert set(decl.parameters.required) == {"finding_id", "file_path", "new_content", "rationale"}


def test_cli_requires_credentials(monkeypatch, capsys, customer_repo):
    for var in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_GENAI_USE_VERTEXAI"):
        monkeypatch.delenv(var, raising=False)
    assert swarm.main(["--repo", str(customer_repo)]) == 2
    assert "GEMINI_API_KEY" in capsys.readouterr().err


# --------------------------------------------------------------------------- MCP
def test_mcp_server_drives_the_same_session(customer_repo, tmp_path, fake_probe):
    import asyncio

    from src.mcp import pqc_mcp_server as srv

    names = {t.name for t in asyncio.run(srv.mcp.list_tools())}
    assert names == {"start_audit", *AuditSession.TOOLS}
    out = str(tmp_path / "audit")
    started = json.loads(srv.start_audit(str(customer_repo), out, allowed_hosts=["api.example.test"]))
    assert started["test_cmd"].startswith("python -m pytest")
    assert "crypto assets" in json.loads(srv.discover(out))["summary"]
    assert "not in the authorized scope" in json.loads(srv.probe_endpoint(out, "other.test"))["error"]
    fin = json.loads(srv.finalize(out, "via MCP"))
    assert fin["status"] == "finalized"
    assert verify_audit_pack(out)["valid"]
