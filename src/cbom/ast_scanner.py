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

VULNERABLE_JWT_ALGS = {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256"}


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
    def __init__(self, filepath: str):
        self.filepath = filepath
        self.findings: list[CryptoFinding] = []

    def visit_Call(self, node: ast.Call):
        func_name = ""
        if isinstance(node.func, ast.Attribute):
            func_name = node.func.attr
        elif isinstance(node.func, ast.Name):
            func_name = node.func.id

        if func_name in VULNERABLE_CALLS:
            alg, prim, q_level = VULNERABLE_CALLS[func_name]
            # rsa.generate_private_key(...) vs ec.generate_private_key(...): name the family precisely.
            if func_name == "generate_private_key" and isinstance(node.func, ast.Attribute):
                owner = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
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

        for kw in node.keywords:
            if kw.arg == "algorithm" and isinstance(kw.value, ast.Constant):
                if kw.value.value in VULNERABLE_JWT_ALGS:
                    self.findings.append(
                        CryptoFinding(
                            source="code",
                            location=f"{self.filepath}:{node.lineno}",
                            algorithm=f"JWT-{kw.value.value}",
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
    visitor = _CryptoASTVisitor(location)
    visitor.visit(ast.parse(source))
    return visitor.findings


def scan_directory_ast(root_dir: str) -> list[CryptoFinding]:
    findings = []
    for path in Path(root_dir).rglob("*.py"):
        try:
            findings.extend(scan_python_source(path.read_text(encoding="utf-8"), str(path)))
        except (SyntaxError, UnicodeDecodeError, ValueError):
            continue
    return findings
