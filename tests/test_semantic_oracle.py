"""Semantic discovery, call-graph reachability, crypto-library inventory, toolchain provisioning, the test oracle
(baseline + mutation) and the agentic Hunter."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from src.agents.session import AuditSession, ToolError
from src.cbom import dependencies, semantic
from src.cbom.repo_scanner import scan_repository
from src.cbom.risk_and_bom import build_cyclonedx_1_7_cbom
from src.remediation import toolchain as T
from src.remediation.sandbox import count_tests, docker_available


def _scan(text, rel):
    lang = semantic.EXT_LANG["." + rel.rsplit(".", 1)[1]]
    findings, model = semantic.scan_semantic(text, rel, lang)
    return {(f.algorithm, f.nist_quantum_level) for f in findings}, findings, model


# --------------------------------------------------------------------------- semantic catalog per language
@pytest.mark.parametrize("rel,code,expected", [
    ("A.java", '''import java.security.KeyPairGenerator;
class A { static final String ALG = "RSA";
  void g() throws Exception { KeyPairGenerator.getInstance(ALG); javax.crypto.KEM.getInstance("ML-KEM");
    com.auth0.jwt.algorithms.Algorithm.RSA256(pub, priv); } }''',
     {("RSA", 0), ("ML-KEM", 3), ("JWT-RSA256", 0)}),
    ("B.kt", '''import java.security.KeyPairGenerator as KPG
const val ALG = "EC"
fun gen() { KPG.getInstance(ALG); java.security.Signature.getInstance("SHA256withRSA") }''',
     {("EC", 0), ("SHA256withRSA", 0)}),
    ("c.go", '''package m
import (
  r "crypto/rsa"
  "crypto/ecdh"
  "crypto/tls"
  "crypto/mlkem"
  jwt "github.com/golang-jwt/jwt/v5"
)
func a() { r.GenerateKey(nil, 2048); ecdh.P256(); mlkem.GenerateKey768() }
func b() { _ = jwt.NewWithClaims(jwt.SigningMethodRS256, nil); _ = []tls.CurveID{tls.X25519MLKEM768} }''',
     {("RSA", 0), ("ECDH-P256", 0), ("ML-KEM-768", 3), ("JWT-RS256", 0), ("X25519MLKEM768", 3)}),
    ("d.js", '''const { generateKeyPairSync: gk } = require("node:crypto");
const EC = require("elliptic").ec;
const forge = require("node-forge");
gk("ed25519"); new EC("secp256k1"); forge.pki.rsa.generateKeyPair(2048);
jwt.sign(p, k, { algorithm: "ES256" });''',
     {("Ed25519", 0), ("ECC-secp256k1", 0), ("RSA", 0), ("JWT-ES256", 0)}),
    ("e.ts", '''import { ml_kem768 } from "@noble/post-quantum/ml-kem";
export async function k() { await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, []); ml_kem768.keygen(); }''',
     {("WebCrypto-ECDSA", 0), ("ml_kem768", 3)}),
    ("F.cs", '''using System.Security.Cryptography;
class F { void K() { var r = RSA.Create(2048); var m = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
  var c = new SigningCredentials(k, SecurityAlgorithms.EcdsaSha256); } }''',
     {("RSA", 0), ("MLKem", 3), ("JWT-EcdsaSha256", 0)}),
    ("g.rs", '''use rsa::RsaPrivateKey;
use jsonwebtoken::EncodingKey;
fn h() { let k = RsaPrivateKey::new(&mut rng, 2048); let e = EncodingKey::from_ec_pem(b""); }''',
     {("RSA", 0), ("JWT-EC", 0)}),
    ("h.c", '''static const char *G = "X25519:P-256";
int f(void) { RSA *r = RSA_new(); SSL_CTX_set1_groups_list(c, G); SSL_CTX_set1_groups_list(c, "X25519MLKEM768:X25519");
  OQS_KEM *k = OQS_KEM_new(OQS_KEM_alg_ml_kem_768); crypto_box_keypair(pk, sk); return 0; }''',
     {("RSA", 0), ("TLS-groups:X25519:P-256", 0), ("TLS-groups:X25519MLKEM768:X25519", 3), ("ml_kem_768", 3),
      ("libsodium-X25519", 0)}),
])
def test_semantic_catalog(rel, code, expected):
    got, findings, _ = _scan(code, rel)
    assert expected <= got, expected - got
    assert all(f.detector.startswith("sem-") and f.evidence for f in findings)


def test_semantic_ignores_comments_and_strings_outside_calls():
    got, _, _ = _scan('class A {\n  // KeyPairGenerator.getInstance("RSA");\n  String doc = "uses RSA";\n}\n', "A.java")
    assert got == set()


def test_constant_and_alias_resolution_in_model():
    _, _, m = _scan('package m\nimport r "crypto/rsa"\nconst Curve = "P-384"\nfunc f() { r.GenerateKey(nil, 1) }\n', "x.go")
    assert m.imports["r"] == "crypto/rsa" and m.constants["Curve"] == "P-384"
    assert m.calls[0].resolved == "crypto/rsa.GenerateKey"


# --------------------------------------------------------------------------- reachability across wrappers and files
@pytest.fixture
def wrapped_repo(tmp_path):
    (tmp_path / "go.mod").write_text("module example.com/svc\n\ngo 1.22\n")
    (tmp_path / "keys").mkdir()
    (tmp_path / "keys" / "keys.go").write_text(
        'package keys\nimport "crypto/rsa"\nimport "crypto/rand"\n'
        "func NewSigner() *rsa.PrivateKey {\n\tk, _ := rsa.GenerateKey(rand.Reader, 2048)\n\treturn k\n}\n")
    (tmp_path / "api.go").write_text(
        'package main\nimport "net/http"\nfunc issue() { keys.NewSigner() }\n'
        "func Token(w http.ResponseWriter, r *http.Request) { issue() }\n")
    (tmp_path / "batch.go").write_text('package main\nimport "crypto/ecdh"\nfunc nightly() { ecdh.P384() }\n')
    return tmp_path


def test_wrapper_tracing_upgrades_exposure(wrapped_repo):
    findings, ledger = scan_repository(wrapped_repo)
    rsa = next(f for f in findings if f.algorithm == "RSA")
    assert rsa.exposure == "external" and rsa.context["exposure_upgraded_from"] == "internal"
    assert rsa.context["wrapped_by"].startswith("NewSigner (keys/keys.go:4)")
    assert any(c.startswith("issue (api.go") for c in rsa.context["callers"])
    assert rsa.context["entry_points"][0].startswith("Token (api.go")
    ecdh = next(f for f in findings if f.algorithm == "ECDH-P384")
    assert ecdh.exposure == "internal" and ecdh.context["reachability"] == "no in-repo callers found"
    assert ledger["semantic"]["files_parsed_by_language"]["go"] == 3
    assert ledger["semantic"]["vulnerable_findings_by_reachability"]["entry"] == 1
    props = {p["name"]: p["value"] for p in build_cyclonedx_1_7_cbom([rsa])["components"][0]["properties"]}
    assert props["pqc:reachability"].startswith("reachable from entry point Token")
    assert props["pqc:exposure-upgraded-from"] == "internal" and "NewSigner" in props["pqc:wrapped-by"]


def test_js_route_handlers_are_entry_points(tmp_path):
    (tmp_path / "wrap.js").write_text('const c = require("crypto");\nfunction mk() { return c.generateKeyPairSync("rsa", {}); }\n'
                                      "module.exports = { mk };\n")
    (tmp_path / "app.js").write_text('const { mk } = require("./wrap");\napp.post("/k", (req, res) => res.json(mk()));\n')
    findings, _ = scan_repository(tmp_path)
    f = next(f for f in findings if f.algorithm == "RSA")
    assert f.exposure == "external" and "<route app.post>" in f.context["entry_points"][0]


# --------------------------------------------------------------------------- mutation operator
@pytest.mark.parametrize("rel,code,line", [
    ("A.java", "class A {\n  int f() {\n    return 1;\n  }\n}\n", 3),
    ("B.kt", "fun f(): Int {\n  return 1\n}\n", 2),
    ("c.go", "package m\n\nfunc f() int {\n\treturn 1\n}\n", 4),
    ("d.js", "function f() {\n  return 1;\n}\n", 2),
    ("e.ts", "export const f = (): number => {\n  return 1;\n};\n", 2),
    ("F.cs", "class F {\n  int G() {\n    return 1;\n  }\n}\n", 3),
    ("g.rs", "fn f() -> i32 {\n    1\n}\n", 2),
    ("h.c", "int f(void) {\n  return 1;\n}\n", 2),
])
def test_mutation_is_function_scoped_and_parses(rel, code, line):
    mutated, scope = semantic.mutate(code, rel, line)
    assert scope == "function" and "pqc-mutation" in mutated
    lang = semantic.EXT_LANG["." + rel.rsplit(".", 1)[1]]
    assert not semantic._parser(lang).parse(mutated.encode()).root_node.has_error, mutated


def test_python_mutation_skips_docstring():
    code = 'def f():\n    """doc"""\n    return 1\n'
    mutated, scope = semantic.mutate(code, "m.py", 3)
    assert scope == "function" and mutated.splitlines()[2] == '    raise RuntimeError("pqc-mutation")'
    compile(mutated, "m.py", "exec")


# --------------------------------------------------------------------------- dependency inventory
def test_crypto_library_inventory(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"jsonwebtoken": "^9.0.0", "express": "4",
                                                                        "@noble/post-quantum": "0.4.0"}}))
    (tmp_path / "requirements.txt").write_text("cryptography==44.0.0\nrequests\n")
    (tmp_path / "go.mod").write_text("module m\n\ngo 1.24\n\nrequire (\n\tgolang.org/x/crypto v0.31.0\n"
                                     "\tgithub.com/cloudflare/circl v1.6.0\n)\n")
    (tmp_path / "pom.xml").write_text("<project><dependencies><dependency><groupId>org.bouncycastle</groupId>"
                                      "<artifactId>bcprov-jdk18on</artifactId><version>1.80</version></dependency>"
                                      "</dependencies></project>")
    (tmp_path / "Cargo.toml").write_text('[dependencies]\nrsa = "0.9"\nml-kem = "0.2"\n')
    (tmp_path / "app.csproj").write_text('<Project><ItemGroup><PackageReference Include="Portable.BouncyCastle" '
                                         'Version="1.9.0" /></ItemGroup></Project>')
    (tmp_path / "auth.js").write_text('const jwt = require("jsonwebtoken");\nmodule.exports = (p) => jwt.sign(p, process.env.K, cfg);\n')
    _, ledger = scan_repository(tmp_path)
    libs = {lib["name"]: lib for lib in ledger["crypto_libraries"]}
    assert libs["jsonwebtoken"]["category"] == "classical" and libs["@noble/post-quantum"]["category"] == "pqc"
    assert libs["golang.org/x/crypto"]["category"] == "classical"  # v0.31 < v0.36: no ML-KEM SSH yet
    assert "upgrade" in libs["golang.org/x/crypto"]["note"]
    assert libs["github.com/cloudflare/circl"]["category"] == "pqc"
    assert libs["org.bouncycastle:bcprov-jdk18on"]["category"] == "pqc-capable"
    assert libs["rsa"]["category"] == "classical" and libs["ml-kem"]["category"] == "pqc"
    assert libs["Portable.BouncyCastle"]["category"] == "classical" and libs["cryptography"]["category"] == "classical"
    assert "express" not in libs and "requests" not in libs
    # algorithm comes from config: imported, but nothing detectable -> lead for the Hunter
    assert libs["jsonwebtoken"]["imported_without_detected_crypto"] == ["auth.js"]
    assert libs["jsonwebtoken"]["hidden_usage_lead"] is True
    assert ledger["crypto_libraries_summary"]["hidden_usage_leads"] >= 1


def test_manifest_detection():
    for name in ("package.json", "go.mod", "requirements-dev.txt", "Api.csproj", "Cargo.toml", "build.gradle.kts"):
        assert dependencies.is_manifest(Path(name)), name
    assert not dependencies.is_manifest(Path("README.md"))


# --------------------------------------------------------------------------- toolchain provisioning
def test_toolchain_detection_monorepo(tmp_path):
    (tmp_path / "svc").mkdir()
    (tmp_path / "svc" / "go.mod").write_text("module m\n\ngo 1.22\n")
    (tmp_path / "pay").mkdir()
    (tmp_path / "pay" / "go.mod").write_text("module p\n\ngo 1.25.1\n")
    (tmp_path / "java").mkdir()
    (tmp_path / "java" / "pom.xml").write_text("<project><properties><maven.compiler.release>17"
                                               "</maven.compiler.release></properties></project>")
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "package.json").write_text(json.dumps({"scripts": {"test": "jest"}, "engines": {"node": ">=20"}}))
    (tmp_path / "web" / "package-lock.json").write_text("{}")
    (tmp_path / "rs").mkdir()
    (tmp_path / "rs" / "Cargo.toml").write_text("[package]\nname='x'\n")
    (tmp_path / "net").mkdir()
    (tmp_path / "net" / "Api.csproj").write_text("<Project><PropertyGroup><TargetFramework>net10.0</TargetFramework>"
                                                 "</PropertyGroup></Project>")
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / "node_modules" / "x" / "go.mod").write_text("module ignored\n")
    tcs = T.detect(tmp_path)
    by = {t.workdir: t for t in tcs}
    assert set(by) == {"svc", "pay", "java", "web", "rs", "net"}
    assert by["svc"].base_image == "golang:1.24" and by["pay"].base_image == "golang:1.25"
    assert by["svc"].env["GOPROXY"] == "off" and "go test" in by["svc"].test_cmd
    assert by["java"].base_image == "maven:3-eclipse-temurin-25" and " -o " in by["java"].test_cmd
    assert by["web"].base_image == "node:20" and by["web"].prepare[0].startswith("npm ci --ignore-scripts")
    assert by["rs"].test_cmd == "cargo test --offline"
    assert by["net"].base_image == "mcr.microsoft.com/dotnet/sdk:10.0"
    assert T.for_file(tcs, "pay/internal/k.go").workdir == "pay"
    assert T.for_file(tcs, "docs/x.md") is None
    df = T.dockerfile(by["web"])
    assert "COPY . /pqc-prefetch" in df and "mv node_modules /node_modules" in df and "rm -rf /pqc-prefetch" in df
    assert T.image_tag(tmp_path, by["svc"]) != T.image_tag(tmp_path, by["pay"])


def test_agent_sandbox_validation():
    for ok in ("golang:1.25", "node:22", "maven:3-eclipse-temurin-25", "mcr.microsoft.com/dotnet/sdk:10.0", "rust:1"):
        assert T.image_allowed(ok), ok
    for bad in ("evil/runner:latest", "ghcr.io/x/y:1", "golang:1.25; rm -rf /", "../x"):
        assert not T.image_allowed(bad), bad
    assert T.image_allowed("ghcr.io/acme/builder:2", "ghcr.io/acme/")
    for ok in ("go test ./...", "mvn -B -o test", "npm test", "cargo test --offline", "dotnet test --no-restore",
               "python -m pytest -q", "sh ./gradlew test --offline"):
        assert T.test_cmd_allowed(ok), ok
    for bad in ("echo 5 passed", "true", "go test ./... || true", "npm test; exit 0", "go test $(echo)",
                "pytest > /dev/null", "go test ./... | tee x"):
        assert not T.test_cmd_allowed(bad), bad


@pytest.mark.parametrize("out,n", [
    ("===== 3 passed, 1 failed in 0.2s =====", 4), ("--- PASS: TestA (0.00s)\n--- PASS: TestB (0.00s)", 2),
    ("Tests:       6 total", 6), ("  4 passing (3ms)", 4), ("test result: ok. 3 passed; 0 failed;", 3),
    ("Passed!  - Failed:     0, Passed:     5, Skipped:     0, Total:     5", 5), ("PQC-JUNIT tests=9", 9),
    ("[INFO] Tests run: 7, Failures: 0, Errors: 0, Skipped: 0", 7), ("==== no tests ran in 0.01s ====", 0),
    ("hello", None),
])
def test_count_tests(out, n):
    assert count_tests(out) == n


# --------------------------------------------------------------------------- oracle (process isolation)
VULN = '''from cryptography.hazmat.primitives.asymmetric import rsa


def make_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def version():
    return 1
'''
FIX = '''import hashlib


def make_key():
    return hashlib.sha3_256(b"placeholder: ML-KEM-768 keypair from the KMS").digest()


def version():
    return 1
'''


def _repo(tmp_path, test_body):
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("")
    (repo / "app" / "k.py").write_text(VULN)
    (repo / "tests").mkdir()
    (repo / "tests" / "test_k.py").write_text(test_body)
    (repo / "pytest.ini").write_text("[pytest]\n")
    return repo


def _session(tmp_path, repo, **kw):
    s = AuditSession.create(repo, tmp_path / "out", use_docker=False, **kw)
    s.discover()
    fid = next(c["bom-ref"] for c in s._cbom()["components"]
               if any(p["value"] == "app/k.py:5" for p in c["properties"]))
    return s, fid


def test_oracle_labels_unexercised_fix(tmp_path):
    repo = _repo(tmp_path, "from app.k import version\n\n\ndef test_v():\n    assert version() == 1\n")
    s, fid = _session(tmp_path, repo)
    res = s.call("propose_fix", {"finding_id": fid, "file_path": "app/k.py", "new_content": FIX, "rationale": "x"})
    assert res["status"] == "verified_applied", res
    assert res["oracle"]["baseline_tests"] == 1 and res["oracle"]["mutation"] == "not-exercised"
    assert "do not exercise" in res["tests"]


def test_oracle_requires_exercised_tests_when_asked(tmp_path):
    repo = _repo(tmp_path, "from app.k import version\n\n\ndef test_v():\n    assert version() == 1\n")
    s, fid = _session(tmp_path, repo, require_exercised_tests=True)
    res = s.call("propose_fix", {"finding_id": fid, "file_path": "app/k.py", "new_content": FIX, "rationale": "x"})
    assert "do not exercise" in res["error"] and "--require-exercised-tests" in res["error"]


def test_oracle_exercised(tmp_path):
    repo = _repo(tmp_path, "from app.k import make_key\n\n\ndef test_k():\n    assert make_key()\n")
    s, fid = _session(tmp_path, repo, require_exercised_tests=True)
    res = s.call("propose_fix", {"finding_id": fid, "file_path": "app/k.py", "new_content": FIX, "rationale": "x"})
    assert res["status"] == "verified_applied" and res["oracle"]["mutation"] == "exercised", res
    assert "made them fail" in res["tests"]


def test_oracle_rejects_red_baseline_and_empty_suites(tmp_path):
    repo = _repo(tmp_path, "def test_broken():\n    assert False\n")
    s, fid = _session(tmp_path, repo)
    res = s.call("propose_fix", {"finding_id": fid, "file_path": "app/k.py", "new_content": FIX, "rationale": "x"})
    assert "already fail on the unmodified code" in res["error"]
    assert s.state["fixes"] == [] and s.state["rejected"] == []  # an oracle problem does not burn fix attempts

    repo2 = tmp_path / "r2"
    shutil.copytree(repo, repo2)
    (repo2 / "tests" / "test_k.py").write_text("x = 1\n")
    s2 = AuditSession.create(repo2, tmp_path / "out2", use_docker=False)
    s2.discover()
    res = s2.call("propose_fix", {"finding_id": fid, "file_path": "app/k.py", "new_content": FIX, "rationale": "x"})
    assert "ran no tests" in res["error"]


def test_configure_sandbox_guardrails(tmp_path):
    repo = _repo(tmp_path, "def test_ok():\n    pass\n")
    s = AuditSession.create(repo, tmp_path / "o1", use_docker=False, test_cmd="python -m pytest -q")
    assert "operator configured the sandbox" in s.call("configure_sandbox", {"base_image": "golang:1.25",
                                                                             "test_cmd": "go test ./..."})["error"]
    s = AuditSession.create(repo, tmp_path / "o2", use_docker=False)
    assert "Docker is not available" in s.call("configure_sandbox", {"base_image": "golang:1.25",
                                                                     "test_cmd": "go test ./..."})["error"]


# --------------------------------------------------------------------------- Hunter
@pytest.fixture
def config_driven_repo(tmp_path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Keys.java").write_text(
        "class Keys {\n  KeyPair make(Config cfg) throws Exception {\n"
        '    return KeyPairGenerator.getInstance(cfg.get("crypto.keyAlgorithm")).generateKeyPair();\n  }\n'
        "  int unrelated() { return 42; }\n"
        '  void legacy() throws Exception { KeyPairGenerator.getInstance("EC"); }\n}\n')
    (repo / "application.properties").write_text("crypto.keyAlgorithm=RSA\n")
    (repo / "src" / "Util.java").write_text("class Util {\n  int add(int a, int b) { return a + b; }\n}\n")
    return repo


def test_hunter_reports_are_evidence_checked(config_driven_repo, tmp_path):
    s = AuditSession.create(config_driven_repo, tmp_path / "out", use_docker=False, allow_untested_fixes=True)
    s.discover()
    known = [c for c in s._cbom()["components"] if c["name"] == "EC"]
    assert known and not any(c["name"] == "RSA" for c in s._cbom()["components"]), "RSA comes from config only"

    why = "KeyPairGenerator algorithm comes from crypto.keyAlgorithm=RSA in application.properties"
    ok = s.call("report_finding", {"file_path": "src/Keys.java", "line": 3, "algorithm": "RSA", "primitive": "pke",
                                   "reasoning": why, "exposure": "external", "data_ttl_years": 10})
    assert ok["status"] == "accepted" and ok["finding_id"] == "agent-001", ok
    bad = [
        ({"file_path": "src/Util.java", "line": 2, "algorithm": "RSA"}, "no cryptographic evidence"),
        ({"line": 6, "algorithm": "EC"}, "already in the inventory"),
        ({"line": 3, "algorithm": "ML-KEM-768"}, "quantum-vulnerable crypto only"),
        ({"line": 99, "algorithm": "RSA"}, "does not exist"),
    ]
    for args, msg in bad:
        res = s.call("report_finding", {"file_path": "src/Keys.java", "primitive": "pke", "reasoning": why, **args})
        assert msg in (res.get("error") or " ".join(res.get("reasons", []))), (args, res)
    comp = s._finding("agent-001")
    props = {p["name"]: p["value"] for p in comp["properties"]}
    assert props["pqc:source"] == "agent:hunter:java" and "reviewer must confirm" in props["pqc:confidence"]
    assert len(s.state["hunter_rejected"]) == 3

    # rediscovery keeps agent findings
    s.discover()
    assert s._finding("agent-001")

    # a fix must change the evidence line
    text = (config_driven_repo / "src" / "Keys.java").read_text()
    res = s.call("propose_fix", {"finding_id": "agent-001", "file_path": "src/Keys.java",
                                 "new_content": text.replace("return 42", "return 43"), "rationale": "noop"})
    assert "evidence line is unchanged" in res["reasons"][0]
    fixed = text.replace('cfg.get("crypto.keyAlgorithm")', '"ML-KEM-768"')
    res = s.call("propose_fix", {"finding_id": "agent-001", "file_path": "src/Keys.java", "new_content": fixed,
                                 "rationale": "ML-KEM"})
    assert res["status"] == "verified_applied", res
    assert "reviewer must confirm" in s.state["fixes"][0]["review"]


def test_hunter_findings_excluded_from_readiness(config_driven_repo, tmp_path):
    s = AuditSession.create(config_driven_repo, tmp_path / "out", use_docker=False)
    s.discover()
    s.call("report_finding", {"file_path": "src/Keys.java", "line": 3, "algorithm": "RSA", "primitive": "pke",
                              "reasoning": "algorithm from crypto.keyAlgorithm=RSA in application.properties"})
    s.call("finalize", {})
    bundle = json.loads((tmp_path / "out" / "proof-bundle.json").read_text())
    assert bundle["hunter"]["reported"] == 1 and bundle["hunter"]["open"] == 1
    assert bundle["readiness"]["vulnerable_before"] == 1  # only the deterministic EC finding
    after = json.loads((tmp_path / "out" / "cbom-after.json").read_text())
    assert any(c["bom-ref"] == "agent-001" for c in after["components"]), "unfixed agent finding carried over"
    plan = (tmp_path / "out" / "REMEDIATION-PLAN.md").read_text()
    assert "Agent-reported findings (Hunter)" in plan


# --------------------------------------------------------------------------- Docker: auto-provisioned Go toolchain
@pytest.mark.skipif(not docker_available(), reason="needs a Docker daemon")
def test_e2e_go_toolchain_oracle(tmp_path):
    """Pulls golang:1.24, runs the baseline and mutation in --network none containers, verifies a Go fix."""
    repo = tmp_path / "gorepo"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/k\n\ngo 1.24\n")
    (repo / "k.go").write_text('package k\n\nimport (\n\t"crypto/ecdh"\n\t"crypto/rand"\n)\n\n'
                               "func Shared() []byte {\n\tc := ecdh.P256()\n\tk, _ := c.GenerateKey(rand.Reader)\n"
                               "\treturn k.PublicKey().Bytes()\n}\n")
    (repo / "k_test.go").write_text('package k\n\nimport "testing"\n\nfunc TestShared(t *testing.T) {\n'
                                    '\tif len(Shared()) == 0 {\n\t\tt.Fatal("empty")\n\t}\n}\n')
    s = AuditSession.create(repo, tmp_path / "out", use_docker=True)
    s.discover()
    fid = next(c["bom-ref"] for c in s._cbom()["components"] if c["name"] == "ECDH-P256")
    fix = ('package k\n\nimport "crypto/mlkem"\n\n'
           "func Shared() []byte {\n\tk, _ := mlkem.GenerateKey768()\n\treturn k.EncapsulationKey().Bytes()\n}\n")
    res = s.call("propose_fix", {"finding_id": fid, "file_path": "k.go", "new_content": fix, "rationale": "ML-KEM-768"})
    assert res["status"] == "verified_applied", res
    assert res["oracle"]["sandbox"] == "auto:go" and res["oracle"]["image"].startswith("pqc-sandbox-go:")
    assert res["oracle"]["baseline_tests"] == 1 and res["oracle"]["mutation"] == "exercised"
    assert res["isolation"] == "docker"
    if shutil.which("git"):
        s.call("finalize", {})
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        subprocess.run(["git", "apply", "--check", str(tmp_path / "out" / "remediation.patch")], cwd=repo, check=True)
