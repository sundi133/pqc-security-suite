"""Endpoint targets, SSH / STARTTLS / identity probes, chain analysis, toolchain blockers, outbound
discovery, Mosca + deadlines, SARIF + CI gate, and the self-hosted model provider."""
import json
import socket
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from src.agents import swarm
from src.agents.session import AuditSession
from src.cbom import __main__ as cbom_cli
from src.cbom.ast_scanner import CryptoFinding
from src.cbom.repo_scanner import scan_repository
from src.cbom.risk_and_bom import build_cyclonedx_1_7_cbom, compliance, fingerprint, mosca
from src.cbom.sarif import cbom_to_sarif, compare_to_baseline, gate
from src.redteam import identity_probe, ssh_probe, tls_probe
from src.redteam.findings import endpoint_findings
from src.redteam.targets import TargetError, load_targets_file, parse_target


# --------------------------------------------------------------------------- targets
@pytest.mark.parametrize("raw, host, port, protocol, starttls", [
    ("api.example.com", "api.example.com", 443, "tls", None),
    ("API.Example.com.", "api.example.com", 443, "tls", None),
    ("api.example.com:8443", "api.example.com", 8443, "tls", None),
    ("https://user:secret@api.example.com:8443/v1/pay?x=1#frag", "api.example.com", 8443, "tls", None),
    ("https://api.example.com/health", "api.example.com", 443, "tls", None),
    ("smtp://mail.example.com", "mail.example.com", 25, "starttls", "smtp"),
    ("submission://mail.example.com", "mail.example.com", 587, "starttls", "smtp"),
    ("postgres://db.internal.corp:6432/app", "db.internal.corp", 6432, "starttls", "postgres"),
    ("ldaps://dc1.corp.local", "dc1.corp.local", 636, "tls", None),
    ("ssh://bastion.example.com", "bastion.example.com", 22, "ssh", None),
    ("bastion.example.com:22", "bastion.example.com", 22, "ssh", None),
    ("oidc://login.example.com", "login.example.com", 443, "oidc", None),
    ("[2001:db8::10]:8443", "2001:db8::10", 8443, "tls", None),
    ("https://[2001:db8::10]/x", "2001:db8::10", 443, "tls", None),
    ("10.0.0.5", "10.0.0.5", 443, "tls", None),
    ("*.example.com", "*.example.com", 443, "tls", None),
])
def test_parse_target(raw, host, port, protocol, starttls):
    t = parse_target(raw)
    assert (t.host, t.port, t.protocol, t.starttls) == (host, port, protocol, starttls)
    assert "secret" not in json.dumps(t.to_dict()), "URL credentials must never be stored"


@pytest.mark.parametrize("raw", ["", "gopher://x.example.com", "https://api.example.com:99999", "bad host!",
                                 "api.example.com:abc"])
def test_parse_target_rejects(raw):
    with pytest.raises(TargetError):
        parse_target(raw)


def test_targets_file(tmp_path):
    f = tmp_path / "targets.txt"
    f.write_text("# prod\nhttps://api.example.com:8443/x\n\nssh://bastion.example.com  # jump host\n")
    assert load_targets_file(f) == ["https://api.example.com:8443/x", "ssh://bastion.example.com"]


# --------------------------------------------------------------------------- session scope & dispatch
@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    (r / "app").mkdir(parents=True)
    (r / "app" / "client.py").write_text(
        'import requests\n\nPAY = "https://api.payments-partner.com/v2/charge"\n'
        '# DOCS = "https://commented-out.example-partner.com"\n'
        'IDP = "https://login.acme-idp.net/.well-known/openid-configuration"\n'
        'LOCAL = "https://localhost:8443/x"\n')
    (r / "tests").mkdir()
    (r / "tests" / "test_client.py").write_text('URL = "https://only-in-tests.partner.com"\n')
    return r


def _recording(monkeypatch, name, result):
    calls = []

    def fake(*a, **kw):
        calls.append((a, kw))
        return {**result, "target": f"{a[0]}:{a[1]}"}
    monkeypatch.setattr(f"src.agents.session.{name}", fake)
    return calls


def test_session_url_targets_and_dispatch(repo, tmp_path, monkeypatch):
    tls = _recording(monkeypatch, "probe_endpoint_pqc", {"verdict": "CLASSICAL_ONLY_FALLBACK", "protocol": "tls",
                                                          "key_exchange": "X25519", "remediation": "upgrade",
                                                          "certificate": {"leaf_key": "RSA-2048", "leaf_signature":
                                                                          "sha256WithRSAEncryption", "pq_certificate": False,
                                                                          "leaf_expires": "2027-01-01"}})
    ssh = _recording(monkeypatch, "probe_ssh_kex", {"verdict": "SSH_CLASSICAL_ONLY", "protocol": "ssh",
                                                     "key_exchange": "curve25519-sha256", "pq_kex_offered": [],
                                                     "classical_kex_offered": ["curve25519-sha256"],
                                                     "host_key_algorithms": ["ssh-ed25519"], "remediation": "x"})
    s = AuditSession.create(repo, tmp_path / "out", allowed_hosts=[
        "https://user:pw@api.example.com:8443/v1", "smtp://mail.example.com", "ssh://bastion.example.com",
        "*.corp.example.com"])
    assert s.state["allowed_hosts"] == ["*.corp.example.com", "api.example.com", "bastion.example.com", "mail.example.com"]
    assert "pw" not in (s.out / "session.json").read_text()
    s.call("discover", {})

    r = s.call("probe_endpoint", {"host": "api.example.com"})  # bare host -> operator's port
    assert tls[-1][0][:2] == ("api.example.com", 8443) and r["summary"].endswith("CLASSICAL_ONLY_FALLBACK")
    s.call("probe_endpoint", {"host": "smtp://mail.example.com"})
    assert tls[-1][1]["starttls"] == "smtp" and tls[-1][0][1] == 25
    s.call("probe_endpoint", {"host": "https://app.corp.example.com:9443/login"})  # wildcard scope
    assert tls[-1][0][:2] == ("app.corp.example.com", 9443)
    s.call("probe_endpoint", {"host": "bastion.example.com"})
    assert ssh[-1][0][:2] == ("bastion.example.com", 22)
    assert "not in the authorized scope" in s.call("probe_endpoint", {"host": "https://evil.example.org"})["error"]
    assert "unsupported scheme" in s.call("probe_endpoint", {"host": "gopher://api.example.com"})["error"]

    # live results join the CBOM, are listed, and cannot be "fixed" by editing a file
    cbom = json.loads((s.out / "cbom-before.json").read_text())
    eps = [c for c in cbom["components"] if c["bom-ref"].startswith("ep-")]
    names = {c["name"] for c in eps}
    assert {"TLS-KEX-X25519", "TLS-CERT-RSA-2048", "SSH-KEX-curve25519-sha256", "SSH-HOSTKEY-ssh-ed25519"} <= names
    s.call("probe_endpoint", {"host": "api.example.com"})  # re-probe replaces, never duplicates
    again = [c for c in json.loads((s.out / "cbom-before.json").read_text())["components"] if c["bom-ref"].startswith("ep-")]
    assert len(again) == len(eps)
    listed = {f["id"]: f for f in s.call("list_findings", {"limit": 100})["findings"]}
    ep = next(f for f in listed.values() if f["algorithm"] == "TLS-KEX-X25519")
    assert ep["fixable_in_repo"] is False and ep["mosca"] == "AT RISK NOW"
    err = s.call("propose_fix", {"finding_id": ep["id"], "file_path": "app/client.py", "new_content": "x",
                                 "rationale": "r"})["error"]
    assert "rotation or infrastructure" in err


def test_outbound_hosts_discovered_and_opt_in_probing(repo, tmp_path, monkeypatch):
    calls = _recording(monkeypatch, "probe_endpoint_pqc", {"verdict": "PQC_HYBRID_READY", "protocol": "tls",
                                                            "key_exchange": "X25519MLKEM768", "remediation": "ok"})
    findings, ledger = scan_repository(repo)
    out = ledger["outbound_endpoints"]
    assert set(out) == {"api.payments-partner.com", "login.acme-idp.net"}, out
    assert out["api.payments-partner.com"]["locations"] == ["app/client.py:3"]

    closed = AuditSession.create(repo, tmp_path / "a")
    closed.call("discover", {})
    assert "not in the authorized scope" in closed.call("probe_endpoint", {"host": "api.payments-partner.com"})["error"]

    opened = AuditSession.create(repo, tmp_path / "b", probe_discovered_hosts=True)
    d = opened.call("discover", {})
    assert d["outbound_hosts_probeable"] and "api.payments-partner.com" in d["outbound_hosts"]
    assert opened.call("probe_endpoint", {"host": "api.payments-partner.com"})["verdict"] == "PQC_HYBRID_READY"
    assert calls and "not in the authorized scope" in opened.call("probe_endpoint", {"host": "other.net"})["error"]
    opened.call("write_plan", {})
    plan = (opened.out / "REMEDIATION-PLAN.md").read_text()
    assert "## Outbound dependencies" in plan and "| `api.payments-partner.com` | https | `app/client.py:3` | yes |" in plan


# --------------------------------------------------------------------------- SSH KEXINIT probe (real sockets)
def _fake_ssh_server(kex, host_keys, preamble=b""):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def serve():
        conn, _ = srv.accept()
        with conn:
            conn.sendall(preamble + b"SSH-2.0-OpenSSH_10.0 Debian\r\n")
            conn.recv(256)  # client banner
            conn.sendall(ssh_probe.frame_packet(ssh_probe.build_kexinit(kex, host_keys)))
            conn.recv(16)
        srv.close()
    threading.Thread(target=serve, daemon=True).start()
    return srv.getsockname()[1]


@pytest.mark.parametrize("kex, verdict, first", [
    (["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256", "kex-strict-s-v00@openssh.com"],
     "SSH_PQ_HYBRID_READY", "mlkem768x25519-sha256"),
    (["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"], "SSH_PQ_NON_NIST", "sntrup761x25519-sha512@openssh.com"),
    (["curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group14-sha256"], "SSH_CLASSICAL_ONLY", "curve25519-sha256"),
])
def test_ssh_kex_probe(kex, verdict, first):
    port = _fake_ssh_server(kex, ["ssh-ed25519", "rsa-sha2-512"], preamble=b"Authorized use only\r\n")
    res = ssh_probe.probe_ssh_kex("127.0.0.1", port, timeout=5, include_transcripts=True)
    assert res["verdict"] == verdict and res["key_exchange"] == first
    assert res["server_banner"].startswith("SSH-2.0-OpenSSH_10.0")
    assert res["host_key_algorithms"] == ["ssh-ed25519", "rsa-sha2-512"] and res["kexinit"]["kex_algorithms"] == kex
    assert "kex-strict-s-v00@openssh.com" not in res["classical_kex_offered"]
    names = {f.algorithm: f.nist_quantum_level for f in endpoint_findings(res)}
    assert names[f"SSH-KEX-{first}"] == (3 if verdict == "SSH_PQ_HYBRID_READY" else 0)


def test_ssh_probe_unreachable():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    res = ssh_probe.probe_ssh_kex("127.0.0.1", port, timeout=2)
    assert res["verdict"] == "SSH_UNREACHABLE" and endpoint_findings(res) == []


def test_kexinit_rejects_wrong_message():
    with pytest.raises(ssh_probe.SSHProbeError):
        ssh_probe.parse_kexinit(b"\x15" + b"\x00" * 40)


# --------------------------------------------------------------------------- deep TLS probe: groups, TLS 1.2, chain
def _chain_pems():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import NameOID

    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Example Root CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(1).not_valid_before(now).not_valid_after(now + timedelta(days=365 * 20)).sign(ca_key, hashes.SHA256()))
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api.example.com")]))
            .issuer_name(ca_name).public_key(leaf_key.public_key()).serial_number(2).not_valid_before(now)
            .not_valid_after(now + timedelta(days=90)).sign(ca_key, hashes.SHA384()))
    return [c.public_bytes(serialization.Encoding.PEM).decode() for c in (leaf, ca)]


def _openssl_fake(groups_ok, tls12=False, chain=""):
    import subprocess

    calls = []

    def fake(cmd, **_kw):
        calls.append(cmd)
        grp = cmd[cmd.index("-groups") + 1] if "-groups" in cmd else None
        if "-tls1_2" in cmd and tls12:
            out = f"{chain}\nNew, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384\nProtocol  : TLSv1.2\n"
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
        if grp in groups_ok:
            out = (f"{chain if '-showcerts' in cmd else ''}\nNegotiated TLS1.3 group: {grp}\n"
                   "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n")
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="New, (NONE), Cipher is (NONE)\n", stderr="")
    return fake, calls


def test_deep_tls_probe_groups_and_chain(monkeypatch):
    chain = "\n".join(_chain_pems())
    fake, calls = _openssl_fake({"X25519MLKEM768", "X25519", "SecP384r1MLKEM1024"}, chain=chain)
    monkeypatch.setattr(tls_probe.subprocess, "run", fake)
    res = tls_probe.probe_endpoint_pqc("api.example.com", 443, starttls="smtp")
    assert res["verdict"] == "PQC_HYBRID_READY" and res["protocol"] == "starttls-smtp"
    assert res["pq_groups_supported"] == ["X25519MLKEM768", "SecP384r1MLKEM1024"]
    assert all(c[c.index("-starttls") + 1] == "smtp" for c in calls)
    leaf, root = res["certificate_chain"]
    assert (leaf["role"], leaf["key_algorithm"], leaf["signature_algorithm"]) == ("leaf", "ECDSA-secp256r1",
                                                                                 "sha384WithRSAEncryption")
    assert (root["role"], root["key_algorithm"], root["valid_past_2030"]) == ("root", "RSA-3072", True)
    assert res["certificate"]["classical_cas"] == ["RSA-3072"] and res["certificate"]["pq_certificate"] is False
    assert "classical signatures" in res["remediation"]
    assert "certificates_pem" not in res["pqc_probe"]
    kinds = {f.algorithm: f.nist_quantum_level for f in endpoint_findings(res)}
    assert kinds == {"TLS-KEX-X25519MLKEM768": 3, "TLS-CERT-ECDSA-secp256r1": 0}


def test_tls12_only_endpoint(monkeypatch):
    fake, _ = _openssl_fake(set(), tls12=True, chain="\n".join(_chain_pems()))
    monkeypatch.setattr(tls_probe.subprocess, "run", fake)
    res = tls_probe.probe_endpoint_pqc("legacy.example.com", 443)
    assert res["verdict"] == "TLS12_ONLY_NO_PQC" and "TLS 1.3" in res["remediation"]
    assert res["certificate"]["leaf_key"] == "ECDSA-secp256r1"


def test_tls_probe_cli_dispatches_ssh(monkeypatch, capsys):
    seen = {}
    monkeypatch.setattr("src.redteam.ssh_probe.probe_ssh_kex",
                        lambda h, p, include_transcripts=False: seen.update(h=h, p=p) or {"verdict": "SSH_CLASSICAL_ONLY"})
    assert tls_probe.main(["ssh://bastion.example.com:2222"]) == 0
    assert seen == {"h": "bastion.example.com", "p": 2222}
    assert json.loads(capsys.readouterr().out)["verdict"] == "SSH_CLASSICAL_ONLY"


# --------------------------------------------------------------------------- identity provider
def test_identity_probe(monkeypatch):
    fetched = []
    docs = {
        "https://login.example.com/.well-known/openid-configuration": {
            "issuer": "https://login.example.com", "jwks_uri": "https://login.example.com/keys",
            "id_token_signing_alg_values_supported": ["RS256", "ES256"]},
        "https://login.example.com/keys": {"keys": [
            {"kty": "RSA", "kid": "a", "alg": "RS256", "use": "sig", "n": "A" * 342, "e": "AQAB"},
            {"kty": "EC", "kid": "b", "alg": "ES256", "crv": "P-256"}]},
    }
    monkeypatch.setattr(identity_probe, "_get_json", lambda url, host, timeout: fetched.append(url) or docs.get(url))
    res = identity_probe.probe_identity("login.example.com")
    assert res["verdict"] == "IDP_CLASSICAL_SIGNING" and res["signing_key_types"] == ["EC-P-256", "RSA-2048"]
    assert {f.algorithm for f in endpoint_findings(res)} == {"JWT-SIGNING-EC-P-256", "JWT-SIGNING-RSA-2048"}

    docs["https://login.example.com/keys"]["keys"].append({"kty": "AKP", "alg": "ML-DSA-65", "kid": "pq"})
    assert identity_probe.probe_identity("login.example.com")["verdict"] == "IDP_PQ_SIGNING_AVAILABLE"

    docs["https://login.example.com/.well-known/openid-configuration"]["jwks_uri"] = "https://keys.other-cdn.net/jwks"
    fetched.clear()
    res = identity_probe.probe_identity("login.example.com")
    assert not any("other-cdn" in u for u in fetched), "never follow the JWKS to an out-of-scope host"
    assert res["external_jwks_uri"] == "https://keys.other-cdn.net/jwks"
    assert res["verdict"] == "IDP_CLASSICAL_SIGNING" and "add that host to scope" in res["remediation"]
    assert {f.algorithm for f in endpoint_findings(res)} == {"JWT-SIGNING-ES256", "JWT-SIGNING-RS256"}


# --------------------------------------------------------------------------- toolchain blockers + new detectors
@pytest.mark.parametrize("name, content, expected", [
    ("go.mod", "module x\n\ngo 1.22\n", "Go-1.22 (no crypto/mlkem)"),
    ("go.mod", "module x\n\ngo 1.24.2\n", None),
    ("Dockerfile", "FROM python:3.12-slim-bookworm AS build\n", "BaseImage-Debian<=12 (OpenSSL < 3.5)"),
    ("Dockerfile", "FROM --platform=$BUILDPLATFORM ubuntu:22.04\n", "BaseImage-Ubuntu<=24.04 (OpenSSL < 3.5)"),
    ("Dockerfile.prod", "FROM alpine:3.19\n", "BaseImage-Alpine3.19 (OpenSSL < 3.5)"),
    ("Dockerfile", "FROM alpine:3.22\n", None),
    ("Dockerfile", "FROM debian:trixie-slim\n", None),
    ("Containerfile", "FROM registry.access.redhat.com/ubi9/ubi-minimal\n", "BaseImage-RHELUBI7-9 (OpenSSL < 3.5)"),
    ("pom.xml", "<properties><maven.compiler.release>17</maven.compiler.release></properties>\n",
     "Java-17 (no JDK ML-KEM/ML-DSA)"),
    ("build.gradle.kts", "java { toolchain { languageVersion.set(JavaLanguageVersion.of(21)) } }\n",
     "Java-21 (no JDK ML-KEM/ML-DSA)"),
    ("pom.xml", "<java.version>25</java.version>\n", None),
])
def test_toolchain_blockers(tmp_path, name, content, expected):
    (tmp_path / name).write_text(content)
    findings, ledger = scan_repository(tmp_path)
    got = [f.algorithm for f in findings if f.source == "toolchain"]
    assert got == ([expected] if expected else []), got
    if expected:
        assert "toolchain" in ledger["files_scanned_by_language"] or "jvm" in ledger["files_scanned_by_language"]


@pytest.mark.parametrize("name, content, algorithm, level", [
    ("sshd_config", "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n", "SSH-KEX:curve25519-sha256,ecdh-sha2-nistp256", 0),
    ("sshd_config", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n", "SSH-KEX:mlkem768x25519-sha256,curve25519-sha256", 3),
    ("tls.go", "cfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}\n",
     "TLS-groups:tls.X25519, tls.CurveP256", 0),
    ("kem.go", "dk, _ := mlkem.GenerateKey768()\n", "ML-KEM-768", 3),
    ("Tls.java", 'p.setNamedGroups(new String[]{"x25519", "secp256r1"});\n', 'TLS-groups:"x25519", "secp256r1"', 0),
    ("Kem.java", 'KEM k = KEM.getInstance("ML-KEM");\n', "ML-KEM", 3),
    ("envoy.yaml", "ecdh_curves: [X25519, P-256]\n", "TLS-groups:X25519, P-256", 0),
    ("haproxy.cfg", "global\n  ssl-default-bind-curves X25519:P-256\n", "TLS-groups:X25519:P-256", 0),
    ("server.ts", "https.createServer({ ecdhCurve: 'prime256v1' })\n", "TLS-groups:prime256v1", 0),
    ("pq.py", 'import oqs\nsig = oqs.Signature("ML-DSA-87")\n', "ML-DSA-87", 5),
])
def test_tls_ssh_config_and_pq_positive_detectors(tmp_path, name, content, algorithm, level):
    (tmp_path / name).write_text(content)
    findings, _ = scan_repository(tmp_path)
    hit = [f for f in findings if f.algorithm == algorithm]
    assert hit and hit[0].nist_quantum_level == level, [(f.algorithm, f.nist_quantum_level) for f in findings]


# --------------------------------------------------------------------------- Mosca, deadlines, fingerprints
def test_mosca_and_compliance(monkeypatch):
    now = datetime(2026, 6, 1, tzinfo=timezone.utc)
    kem = CryptoFinding("code:go", "a.go:1", "RSA-2048", "pke", 0, "external", 10)
    assert mosca(kem, now)["status"] == "AT RISK NOW"            # 10 + 2 > 2035 - 2026
    short = CryptoFinding("code:go", "a.go:1", "ECDH", "key-agree", 0, "internal", 1)
    assert mosca(short, now)["status"] == "safe to start by 2032"  # 2026 + 9 - 1 - 2
    sig = CryptoFinding("code:go", "a.go:1", "ECDSA", "signature", 0, "internal", 1)
    assert mosca(sig, now)["status"] == "migrate by 2033"
    monkeypatch.setenv("PQC_CRQC_YEAR", "2027")
    assert mosca(sig, now)["status"] == "MIGRATION LATE"
    assert compliance(kem)["nist_ir_8547"] == "deprecated after 2030, disallowed after 2035"
    assert compliance(CryptoFinding("c", "x", "RSA-4096", "pke", 0))["nist_ir_8547"] == "disallowed after 2035"
    assert compliance(sig)["cnsa2"].startswith("2030 if used for software/firmware signing")
    assert compliance(CryptoFinding("c", "x", "ML-KEM-768", "kem", 3))["nist_ir_8547"].startswith("approved")
    assert "Level 5" in compliance(CryptoFinding("c", "x", "ML-KEM-768", "kem", 3))["cnsa2"]
    assert compliance(CryptoFinding("c", "x", "ML-KEM-1024", "kem", 5))["cnsa2"] == "compliant"


def test_fingerprint_survives_line_shifts():
    a = CryptoFinding("code:go", "svc/k.go:10", "RSA", "pke", 0, detector="go-rsa-keygen", evidence="rsa.GenerateKey(r,  2048)")
    b = CryptoFinding("code:go", "svc/k.go:42", "RSA", "pke", 0, detector="go-rsa-keygen", evidence="rsa.GenerateKey(r, 2048)")
    c = CryptoFinding("code:go", "svc/other.go:10", "RSA", "pke", 0, detector="go-rsa-keygen", evidence="rsa.GenerateKey(r, 2048)")
    assert fingerprint(a) == fingerprint(b) != fingerprint(c)


# --------------------------------------------------------------------------- SARIF + CI gate
def _scan_cbom(root):
    return build_cyclonedx_1_7_cbom(scan_repository(root)[0])


def test_sarif_export(tmp_path):
    (tmp_path / "k.go").write_text("package x\nfunc k() { rsa.GenerateKey(rand.Reader, 2048) }\n")
    (tmp_path / "ok.go").write_text("package x\nfunc k() { mlkem.GenerateKey768() }\n")
    sarif = cbom_to_sarif(_scan_cbom(tmp_path))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    (res,) = run["results"]  # the quantum-safe ML-KEM use is inventoried but not an alert
    assert res["ruleId"] == "pqc/sem-go-rsa-pke" and res["level"] == "error"
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "k.go"
    assert res["locations"][0]["physicalLocation"]["region"]["startLine"] == 2
    assert res["partialFingerprints"]["pqcFingerprint/v1"]
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["properties"]["security-severity"] == "8.0" and "post-quantum" in rule["properties"]["tags"]
    assert "NIST IR 8547" in res["message"]["text"] and "Mosca" in res["message"]["text"]


def test_cli_gate_with_baseline(tmp_path, capsys):
    repo = tmp_path / "r"
    repo.mkdir()
    (repo / "k.go").write_text("package x\nfunc k() { rsa.GenerateKey(rand.Reader, 2048) }\n")
    base = tmp_path / "base.json"
    assert cbom_cli.main([str(repo), "--out", str(base), "--sarif", str(tmp_path / "a.sarif")]) == 0
    assert json.loads((tmp_path / "a.sarif").read_text())["runs"][0]["results"]

    # the existing finding moves down a few lines: not new, so the gate passes
    (repo / "k.go").write_text("package x\n\n// moved\n\nfunc k() { rsa.GenerateKey(rand.Reader, 2048) }\n")
    assert cbom_cli.main([str(repo), "--out", str(tmp_path / "c.json"), "--baseline", str(base),
                          "--fail-on", "P2-MEDIUM"]) == 0
    assert "0 new, 0 fixed, 1 unchanged" in capsys.readouterr().err

    # a change introduces new vulnerable crypto: the gate fails and annotates the file
    (repo / "new.go").write_text("package x\nfunc e() { ecdh.P256() }\n")
    assert cbom_cli.main([str(repo), "--out", str(tmp_path / "d.json"), "--baseline", str(base),
                          "--fail-on", "P2-MEDIUM"]) == 1
    err = capsys.readouterr().err
    assert "::error file=new.go::" in err and "1 new" in err
    assert cbom_cli.main([str(repo), "--out", str(tmp_path / "e.json"), "--fail-on", "none"]) == 0


def test_compare_and_gate_helpers(tmp_path):
    (tmp_path / "k.go").write_text("package x\nfunc k() { rsa.GenerateKey(rand.Reader, 2048) }\n")
    cb = _scan_cbom(tmp_path)
    diff = compare_to_baseline(cb, {"components": []})
    assert len(diff["new"]) == 1 and diff["fixed"] == []
    assert gate(diff["new"], "P0-CRITICAL") == [] and len(gate(diff["new"], "P3-LOW")) == 1


def test_github_action_definition():
    import yaml

    action = yaml.safe_load(Path("action.yml").read_text())
    assert action["runs"]["using"] == "composite"
    assert {"path", "fail-on", "baseline", "upload-sarif", "image"} <= set(action["inputs"])
    script = action["runs"]["steps"][0]["run"]
    assert "--network none" in script and "python -m src.cbom /scan" in script


# --------------------------------------------------------------------------- self-hosted model provider
def test_self_hosted_provider(monkeypatch, tmp_path):
    from src.agents.providers import SelfHostedAgent, credentials_problem

    monkeypatch.delenv("PQC_LLM_BASE_URL", raising=False)
    assert "PQC_LLM_BASE_URL" in credentials_problem("self-hosted")
    with pytest.raises(ValueError, match="--model is required"):
        SelfHostedAgent()
    created = {}

    class FakeOpenAI:
        def __init__(self, **kw):
            created.update(kw)
    monkeypatch.setattr("openai.OpenAI", FakeOpenAI)
    agent = swarm.build_agent("self-hosted", "qwen3-coder", 5, llm_base_url="http://vllm.internal:8000/v1")
    agent._client()
    assert created["base_url"] == "http://vllm.internal:8000/v1" and created["api_key"] == "not-needed"
    assert agent._extra_body() is None and agent.provider == "self-hosted"


def test_cli_self_hosted_and_targets_file(monkeypatch, tmp_path, repo):
    targets = tmp_path / "t.txt"
    targets.write_text("https://api.example.com:8443\nssh://bastion.example.com\n")
    got = {}

    def fake_run_audit(repo_, out, hosts, origins, agent=None, **kw):
        got.update(hosts=hosts, agent=agent, kw=kw)
        Path(out).mkdir(parents=True, exist_ok=True)
        (Path(out) / "EXECUTIVE-REPORT.md").write_text("ok")
        return {"out_dir": str(out)}
    monkeypatch.setattr(swarm, "run_audit", fake_run_audit)
    for v in ("PQC_PROVIDER", "PQC_MODEL", "PQC_LLM_BASE_URL"):
        monkeypatch.delenv(v, raising=False)
    assert swarm.main(["--repo", str(repo), "--out", str(tmp_path / "o"), "--provider", "self-hosted",
                       "--model", "llama3.3", "--llm-base-url", "http://localhost:11434/v1",
                       "--host", "smtp://mail.example.com", "--targets-file", str(targets),
                       "--probe-discovered-hosts"]) == 0
    assert got["hosts"] == ["smtp://mail.example.com", "https://api.example.com:8443", "ssh://bastion.example.com"]
    assert got["agent"].base_url == "http://localhost:11434/v1" and got["kw"]["probe_discovered_hosts"] is True
