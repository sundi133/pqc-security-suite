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
from src.agents.swarm import ClaudeAgent, GeminiAgent, OpenRouterAgent, ScriptedAgent, run_audit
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
    assert not any("ok-nginx" in f.location and f.nist_quantum_level == 0 for f in findings), \
        "hybrid ML-KEM config must not be flagged as vulnerable"
    ok = next(f for f in findings if "ok-nginx" in f.location)
    assert ok.nist_quantum_level == 3 and ok.detector == "config-pq-groups", "migrated config is inventoried as safe"
    assert not any("node_modules" in f.location for f in findings)
    assert not any(f.algorithm == "EC" for f in findings), "commented-out code must be ignored"
    assert "node_modules" in ledger["not_scanned"]["excluded_directories"]
    assert ledger["not_scanned"]["unsupported_extensions"].get(".md") == 1
    assert {"python", "jvm", "go", "javascript", "config", "certificate"} <= set(ledger["files_scanned_by_language"])
    java = next(f for f in findings if f.algorithm == "SHA256withECDSA")
    assert java.evidence.startswith("Signature s = Signature.getInstance") and java.detector == "sem-java-sha256withecdsa-signature"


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
        group = cmd[cmd.index("-groups") + 1] if "-groups" in cmd else "default"
        grp = table.get((target, group))  # unknown group/target: server does not support it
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

    def fake(host, port=443, origin=None, include_transcripts=False, **_kw):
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
    vuln = lambda cb: [c for c in cb["components"] if c["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0]
    assert len(vuln(after)) == len(vuln(before)) - 1  # real re-scan, not model-supplied
    safe = [c for c in after["components"] if c not in vuln(after)]
    assert [(c["name"], c["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"]) for c in safe] \
        == [("ML-KEM-768", 3), ("TLS-groups:X25519MLKEM768:X25519", 3)], "migrated assets are inventoried as safe"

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


_CRED_VARS = ("GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_GENAI_USE_VERTEXAI", "ANTHROPIC_API_KEY",
              "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE", "ANTHROPIC_FEDERATION_RULE_ID", "OPENROUTER_API_KEY",
              "PQC_PROVIDER", "PQC_MODEL")


@pytest.mark.parametrize("provider, expected", [(None, "GEMINI_API_KEY"), ("claude", "ANTHROPIC_API_KEY"),
                                                ("openrouter", "OPENROUTER_API_KEY")])
def test_cli_requires_credentials(monkeypatch, capsys, customer_repo, tmp_path, provider, expected):
    for var in _CRED_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))  # no ~/.config/anthropic profile
    argv = ["--repo", str(customer_repo)] + (["--provider", provider] if provider else [])
    assert swarm.main(argv) == 2
    assert expected in capsys.readouterr().err


def test_build_agent_selects_provider_and_default_model():
    assert isinstance(swarm.build_agent("gemini", None, 5), GeminiAgent)
    claude = swarm.build_agent("claude", None, 5, effort="max", claude_fallbacks=False)
    assert isinstance(claude, ClaudeAgent) and claude.model == "claude-opus-5-5"
    assert claude.effort == "max" and claude.fallbacks is False
    orr = swarm.build_agent("openrouter", "qwen/qwen3-coder", 5, openrouter_allow_data_collection=True)
    assert isinstance(orr, OpenRouterAgent) and orr.model == "qwen/qwen3-coder"
    assert orr.provider_prefs == {"require_parameters": True, "data_collection": "allow"}
    assert OpenRouterAgent().provider_prefs["data_collection"] == "deny"


def test_tool_arguments_validated_before_running():
    from src.agents.providers import tool_specs, validate_args

    def probe_endpoint(host: str, port: int = 443) -> dict:
        """Probe."""
    (spec,) = tool_specs([probe_endpoint])
    assert spec["parameters"]["required"] == ["host"] and spec["parameters"]["additionalProperties"] is False
    assert validate_args(spec, {"host": "a", "port": 8443.0}) == ({"host": "a", "port": 8443}, None)
    assert "missing" in validate_args(spec, {})[1]
    assert "unknown" in validate_args(spec, {"host": "a", "evil": 1})[1]
    assert "must be a string" in validate_args(spec, {"host": 7})[1]
    assert "JSON object" in validate_args(spec, "host=a")[1]


# --------------------------------------------------------------------------- Claude loop (real SDK types, fake transport)
def _claude_msg(content, stop_reason="tool_use", **extra):
    from anthropic.types.beta import BetaMessage

    blocks = []
    for i, c in enumerate(content):
        if isinstance(c, str):
            blocks.append({"type": "text", "text": c})
        else:
            name, args = c
            blocks.append({"type": "tool_use", "id": f"toolu_{len(blocks)}_{name}_{i}", "name": name, "input": args})
    return BetaMessage.model_validate({"id": "msg_x", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
                                       "content": blocks, "stop_reason": stop_reason,
                                       "usage": {"input_tokens": 1, "output_tokens": 1}, **extra})


class _FakeClaude:
    """client.beta.messages.stream(...) -> context manager whose get_final_message() replays a script."""

    def __init__(self, script):
        self.script, self.calls = iter(script), []
        self.beta = self
        self.messages = self

    def stream(self, messages, **params):
        self.calls.append((list(messages), params))
        item = next(self.script)

        class _Stream:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def get_final_message(self):
                if isinstance(item, Exception):
                    raise item
                return item
        return _Stream()


def test_claude_agent_tool_use_loop(customer_repo, tmp_path, fake_probe):
    script = [
        _claude_msg(["Starting discovery.", ("discover", {}), ("list_findings", {"priority": "P0-CRITICAL"})]),
        _claude_msg([("probe_endpoint", {"host": 12345})]),                    # invalid type -> is_error
        _claude_msg([("propose_fix", {"finding_id": "crypto-001", "file_path": "app/crypto.py",
                                      "new_content": "def make_k"})], stop_reason="max_tokens"),
        ValueError("Unable to parse tool parameter JSON from model"),        # re-issued, no tool_result
        _claude_msg(["All done."], stop_reason="end_turn"),                   # -> nudge
        _claude_msg([("finalize", {"executive_summary": "Claude finished after a nudge."})]),
    ]
    client = _FakeClaude(script)
    out = tmp_path / "audit"
    agent = ClaudeAgent(client=client, max_steps=10)
    res = run_audit(str(customer_repo), str(out), ["api.example.test"], agent=agent, use_docker=False)

    assert res["finalize"] is None, "agent finalized itself"
    assert res["agent"]["tool_calls"] == 5 and fake_probe == []

    _, params = client.calls[0]
    assert params["model"] == "claude-opus-5-5"
    assert params["output_config"] == {"effort": "high"} and params["cache_control"] == {"type": "ephemeral"}
    assert params["betas"] == [ClaudeAgent.FALLBACK_BETA] and params["fallbacks"] == "default"
    assert "thinking" not in params and "tool_choice" not in params and "temperature" not in params
    assert {t["name"] for t in params["tools"]} == set(AuditSession.TOOLS)
    assert all(t["eager_input_streaming"] is True for t in params["tools"])
    pf = next(t for t in params["tools"] if t["name"] == "propose_fix")
    assert set(pf["input_schema"]["required"]) == {"finding_id", "file_path", "new_content", "rationale"}

    # Turn 2: both tool results come back in ONE user message, ids matched, assistant content appended verbatim.
    msgs, _ = client.calls[1]
    assert msgs[1]["content"] is script[0].content
    results = msgs[2]["content"]
    assert [r["tool_use_id"] for r in results] == [b.id for b in script[0].content if b.type == "tool_use"]
    assert "crypto assets" in json.loads(results[0]["content"])["summary"] and results[0]["is_error"] is False

    bad = client.calls[2][0][-1]["content"][0]
    assert bad["is_error"] is True and "must be a string" in bad["content"]

    truncated = client.calls[3][0][-1]["content"][0]
    assert truncated["is_error"] is True and "NOT executed" in truncated["content"]
    assert client.calls[4][0] == client.calls[3][0], "unparseable stream re-issues the identical request"
    assert not (out / "patches").exists() or not any((out / "patches").iterdir())

    assert "not finalized" in client.calls[5][0][-1]["content"]
    assert "Claude finished after a nudge." in (out / "EXECUTIVE-REPORT.md").read_text()
    agent_meta = json.loads((out / "proof-bundle.json").read_text())["agent"]
    assert agent_meta["provider"] == "claude" and agent_meta["model"] == "claude-opus-5-5"
    assert agent_meta["tool_calls"] == 3, "only discover, list_findings and finalize reached the session"


def test_claude_refusal_stops_and_runner_finalizes(customer_repo, tmp_path, fake_probe):
    client = _FakeClaude([_claude_msg([], stop_reason="refusal", stop_details={"type": "refusal", "category": "cyber"})])
    out = tmp_path / "audit"
    res = run_audit(str(customer_repo), str(out), [], agent=ClaudeAgent(client=client, fallbacks=False),
                    use_docker=False)
    assert "betas" not in client.calls[0][1] and "fallbacks" not in client.calls[0][1]
    assert res["agent"]["stopped"].startswith("refusal")
    assert res["finalize"]["status"] == "finalized"
    assert "Agent stopped: refusal" in (out / "EXECUTIVE-REPORT.md").read_text()


def test_claude_fallbacks_only_for_supported_models():
    specs = []
    assert "fallbacks" not in ClaudeAgent(model="claude-haiku-5-5")._params("s", specs)
    assert ClaudeAgent(model="claude-sonnet-5-5")._params("s", specs)["fallbacks"] == "default"


# --------------------------------------------------------------------------- OpenRouter loop (real SDK types, fake transport)
def _or_completion(calls=None, content=None, finish="tool_calls"):
    from openai.types.chat import ChatCompletion

    msg = {"role": "assistant", "content": content}
    if calls:
        msg["tool_calls"] = [{"id": f"call_{i}", "type": "function",
                              "function": {"name": n, "arguments": a if isinstance(a, str) else json.dumps(a)}}
                             for i, (n, a) in enumerate(calls)]
    return ChatCompletion.model_validate({"id": "gen-1", "object": "chat.completion", "created": 0,
                                          "model": "z-ai/glm-5.3",
                                          "choices": [{"index": 0, "message": msg, "finish_reason": finish}]})


def test_openrouter_agent_tool_calling_loop(customer_repo, tmp_path, fake_probe):
    script = iter([
        _or_completion([("discover", {}), ("probe_endpoint", '{"host": "api.example.test"')]),  # 2nd: bad JSON
        _or_completion([("probe_endpoint", {"host": "api.example.test"})]),
        _or_completion(content="Done.", finish="stop"),
        _or_completion([("finalize", {"executive_summary": "Open model finished."})]),
    ])
    seen = []

    class _Completions:
        def create(self, **kw):
            seen.append({**kw, "messages": list(kw["messages"])})
            return next(script)

    class _Client:
        chat = type("Chat", (), {"completions": _Completions()})()

    out = tmp_path / "audit"
    res = run_audit(str(customer_repo), str(out), ["api.example.test"],
                    agent=OpenRouterAgent(client=_Client(), max_steps=10), use_docker=False)

    assert res["finalize"] is None and fake_probe == ["api.example.test"]
    first = seen[0]
    assert first["model"] == "z-ai/glm-5.3" and first["tool_choice"] == "auto"
    assert first["extra_body"] == {"provider": {"require_parameters": True, "data_collection": "deny"}}
    assert first["messages"][0]["role"] == "system"
    assert {t["function"]["name"] for t in first["tools"]} == set(AuditSession.TOOLS)

    msgs = seen[1]["messages"]
    assert [m["tool_call_id"] for m in msgs[-2:]] == ["call_0", "call_1"]
    assert msgs[-3]["role"] == "assistant" and len(msgs[-3]["tool_calls"]) == 2
    assert "crypto assets" in json.loads(msgs[-2]["content"])["summary"]
    assert json.loads(msgs[-1]["content"])["error"] == "INVALID_JSON"
    assert "not finalized" in seen[3]["messages"][-1]["content"]
    assert json.loads((out / "proof-bundle.json").read_text())["agent"]["provider"] == "openrouter"


def test_openrouter_truncated_tool_call_not_executed(customer_repo, tmp_path, fake_probe):
    script = iter([_or_completion([("probe_endpoint", {"host": "api.example.test"})], finish="length"),
                   _or_completion([("finalize", {})])])
    seen = []

    class _Completions:
        def create(self, **kw):
            seen.append(list(kw["messages"]))
            return next(script)

    client = type("C", (), {"chat": type("Chat", (), {"completions": _Completions()})()})()
    run_audit(str(customer_repo), str(tmp_path / "audit"), ["api.example.test"],
              agent=OpenRouterAgent(client=client), use_docker=False)
    assert fake_probe == [] and "NOT executed" in seen[1][-1]["content"]


# --------------------------------------------------------------------------- MCP
def test_mcp_server_drives_the_same_session(customer_repo, tmp_path, fake_probe):
    import asyncio

    from src.mcp import pqc_mcp_server as srv

    names = {t.name for t in asyncio.run(srv.mcp.list_tools())}
    assert {"start_audit", *AuditSession.TOOLS}.issubset(names)
    out = str(tmp_path / "audit")
    started = json.loads(srv.start_audit(str(customer_repo), out, allowed_hosts=["api.example.test"]))
    assert started["test_cmd"].startswith("python -m pytest")
    assert "crypto assets" in json.loads(srv.discover(out))["summary"]
    assert "not in the authorized scope" in json.loads(srv.probe_endpoint(out, "other.test"))["error"]
    fin = json.loads(srv.finalize(out, "via MCP"))
    assert fin["status"] == "finalized"
    assert verify_audit_pack(out)["valid"]
