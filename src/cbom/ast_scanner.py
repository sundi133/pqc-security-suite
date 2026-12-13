import ast
from dataclasses import asdict, dataclass, field
from pathlib import Path

VULNERABLE_CALLS = {
    "generate_private_key": ("RSA/ECC", "pke", 0),
    "generate_parameters": ("DH", "key-agree", 0),
    "PKCS1v15": ("RSA", "signature", 0),
    "ECDSA": ("ECDSA", "signature", 0),
}

_MODULE_FAMILY = {"rsa": "RSA", "ec": "ECC", "dsa": "DSA", "dh": "DH"}
_KEY_CLASS_GENERATE = {
    "X25519PrivateKey": ("X25519", "key-agree"),
    "X448PrivateKey": ("X448", "key-agree"),
    "Ed25519PrivateKey": ("Ed25519", "signature"),
    "Ed448PrivateKey": ("Ed448", "signature"),
}

VULNERABLE_JWT_ALGS = {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA"}


@dataclass
class CryptoFinding:
    source: str
    location: str
    algorithm: str
    primitive: str
    nist_quantum_level: int
    exposure: str = "internal"
    data_ttl_years: int = 5
    remediation_hint: str = ""
    detector: str = "python-ast"
    evidence: str = ""
    context: dict = field(default_factory=dict)  # call-graph reachability, callers, confidence

    def to_dict(self) -> dict:
        return asdict(self)


class _CryptoASTVisitor(ast.NodeVisitor):
    def __init__(self, filepath: str, constants: dict[str, str] | None = None):
        self.filepath = filepath
        self.constants = constants or {}
        self.findings: list[CryptoFinding] = []

    def _resolve_strings(self, node: ast.AST) -> list[str]:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return [node.value]
        if isinstance(node, ast.Name) and node.id in self.constants:
            return [self.constants[node.id]]
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            out: list[str] = []
            for elt in node.elts:
                out.extend(self._resolve_strings(elt))
            return out
        return []

    def visit_Call(self, node: ast.Call):
        func_name = ""
        owner = ""
        if isinstance(node.func, ast.Attribute):
            func_name = node.func.attr
            if isinstance(node.func.value, ast.Name):
                owner = node.func.value.id
        elif isinstance(node.func, ast.Name):
            func_name = node.func.id

        if func_name in VULNERABLE_CALLS:
            alg, prim, q_level = VULNERABLE_CALLS[func_name]
            # rsa.generate_private_key(...) vs ec.generate_private_key(...): name the family precisely.
            if func_name == "generate_private_key" and owner:
                alg = _MODULE_FAMILY.get(owner, alg)
            self.findings.append(
                CryptoFinding(
                    source="code",
                    location=f"{self.filepath}:{node.lineno}",
                    algorithm=alg,
                    primitive=prim,
                    nist_quantum_level=q_level,
                    exposure="internal",
                    data_ttl_years=10,
                    remediation_hint="Replace with CryptoAgileEngine (ML-KEM-768 / ML-DSA-65)",
                )
            )
        elif func_name == "generate" and owner in _KEY_CLASS_GENERATE:
            alg, prim = _KEY_CLASS_GENERATE[owner]
            self.findings.append(
                CryptoFinding(
                    source="code",
                    location=f"{self.filepath}:{node.lineno}",
                    algorithm=alg,
                    primitive=prim,
                    nist_quantum_level=0,
                    exposure="internal",
                    data_ttl_years=10,
                    remediation_hint="Replace with CryptoAgileEngine (ML-KEM-768 / ML-DSA-65)",
                )
            )

        for kw in node.keywords:
            if kw.arg in ("algorithm", "algorithms"):
                for val in self._resolve_strings(kw.value):
                    if val in VULNERABLE_JWT_ALGS:
                        self.findings.append(
                            CryptoFinding(
                                source="code",
                                location=f"{self.filepath}:{node.lineno}",
                                algorithm=f"JWT-{val}",
                                primitive="signature",
                                nist_quantum_level=0,
                                exposure="external",
                                data_ttl_years=3,
                                remediation_hint="Migrate token signing to ML-DSA-65 via CryptoAgileEngine",
                            )
                        )
        self.generic_visit(node)


def scan_python_source(source: str, location: str) -> list[CryptoFinding]:
    """AST-scan one Python source string. Raises SyntaxError on unparsable code."""
    tree = ast.parse(source)
    constants: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    constants[tgt.id] = node.value.value
    visitor = _CryptoASTVisitor(location, constants)
    visitor.visit(tree)
    return visitor.findings


def scan_directory_ast(root_dir: str) -> list[CryptoFinding]:
    findings = []
    for path in Path(root_dir).rglob("*.py"):
        try:
            findings.extend(scan_python_source(path.read_text(encoding="utf-8"), str(path)))
        except (SyntaxError, UnicodeDecodeError, ValueError):
            continue
    return findings
