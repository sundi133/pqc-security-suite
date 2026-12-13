"""Semantic crypto discovery: real parse trees instead of line regexes.

For Java, Kotlin, Go, JavaScript/TypeScript, C#, Rust and C/C++ (tree-sitter) and Python (ast) this:

  * resolves imports and aliases   (`import r "crypto/rsa"`, `const {generateKeyPairSync: gk} = require("crypto")`,
                                     `import forge from "node-forge"`, `use rsa::RsaPrivateKey`)
  * resolves string constants      (`static final String ALG = "RSA"; KeyPairGenerator.getInstance(ALG)`)
  * matches a catalog of standard-library AND third-party crypto APIs (JJWT, Nimbus, Auth0, BouncyCastle, Tink,
    golang-jwt, go-jose, x/crypto/ssh, jsonwebtoken, jose, node-forge, node-rsa, elliptic, tweetnacl, @noble,
    WebCrypto, Microsoft.IdentityModel, ring, RustCrypto, OpenSSL EVP, mbedTLS, wolfSSL, libsodium, liboqs, ...)
  * recognizes already-migrated post-quantum usage (ML-KEM / ML-DSA / SLH-DSA) as quantum-safe
  * extracts functions, call sites and HTTP entry points, so repo_scanner can trace crypto hidden behind
    in-repo wrappers back to the handlers that reach it (see trace_reachability)
  * locates the enclosing function of any line, so the test oracle can mutate exactly that code

Everything is deterministic: this is the referee that checks the LLM's fixes, so it must not be an LLM.
"""
from __future__ import annotations

import ast
import functools
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field

from src.cbom.ast_scanner import CryptoFinding

# --------------------------------------------------------------------------- languages
EXT_LANG = {
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".go": "go",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "tsx", ".cs": "csharp", ".rs": "rust",
    ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".py": "python",
}
FAMILY = {"java": "jvm", "kotlin": "jvm", "javascript": "js", "typescript": "js", "tsx": "js",
          "c": "c", "cpp": "c", "go": "go", "csharp": "cs", "rust": "rust", "python": "python"}


@functools.lru_cache(maxsize=None)
def _parser(lang: str):
    try:
        import tree_sitter as ts
        mod = {
            "java": ("tree_sitter_java", "language"), "kotlin": ("tree_sitter_kotlin", "language"),
            "go": ("tree_sitter_go", "language"), "javascript": ("tree_sitter_javascript", "language"),
            "typescript": ("tree_sitter_typescript", "language_typescript"),
            "tsx": ("tree_sitter_typescript", "language_tsx"), "csharp": ("tree_sitter_c_sharp", "language"),
            "rust": ("tree_sitter_rust", "language"), "c": ("tree_sitter_c", "language"),
            "cpp": ("tree_sitter_cpp", "language"),
        }[lang]
        import importlib
        return ts.Parser(ts.Language(getattr(importlib.import_module(mod[0]), mod[1])()))
    except Exception:  # noqa: BLE001 - grammar missing: fall back to regex rules, recorded in the ledger
        return None


def available(lang: str) -> bool:
    return lang == "python" or _parser(lang) is not None


# --------------------------------------------------------------------------- model
@dataclass
class Func:
    name: str
    qualname: str
    start_line: int
    end_line: int
    body_insert: int | None = None  # byte offset right after the body's opening brace (mutation point)
    body_indent: str = ""           # python: indentation of the first body statement
    entry: bool = False             # HTTP/RPC handler


@dataclass
class Call:
    callee: str      # as written, normalized
    resolved: str    # after import/alias resolution
    line: int
    func: str | None  # enclosing function qualname
    strings: list = field(default_factory=list)  # string literals + resolved constants in the arguments
    tokens: list = field(default_factory=list)   # identifiers / member refs in the arguments


@dataclass
class FileModel:
    rel: str
    lang: str
    family: str
    imports: dict = field(default_factory=dict)
    constants: dict = field(default_factory=dict)
    functions: list = field(default_factory=list)
    calls: list = field(default_factory=list)
    refs: list = field(default_factory=list)   # (text, line) of member/selector expressions
    entry_names: set = field(default_factory=set)

    def enclosing(self, line: int) -> Func | None:
        best = None
        for f in self.functions:
            if f.start_line <= line <= f.end_line and (best is None or f.start_line >= best.start_line):
                best = f
        return best


# --------------------------------------------------------------------------- tree-sitter extraction
CALL_TYPES = {"call_expression", "method_invocation", "invocation_expression", "object_creation_expression",
              "new_expression"}
FUNC_TYPES = {"method_declaration", "constructor_declaration", "function_declaration", "function_definition",
              "function_item", "method_definition", "local_function_statement", "generator_function_declaration"}
CLASS_TYPES = {"class_declaration", "class_specifier", "impl_item", "object_declaration", "interface_declaration",
               "struct_specifier", "record_declaration"}
STRING_TYPES = {"string_literal", "interpreted_string_literal", "raw_string_literal", "string",
                "verbatim_string_literal", "template_string", "raw_string_literal_content"}
REF_TYPES = {"field_access", "member_expression", "selector_expression", "scoped_identifier",
             "member_access_expression", "navigation_expression", "qualified_identifier"}
ARG_TYPES = {"argument_list", "arguments", "value_arguments", "call_suffix"}
JVM_ENTRY_ANN = re.compile(r"@(Get|Post|Put|Delete|Patch|Request|Message)Mapping\b|@(GET|POST|PUT|DELETE|PATCH|Path)\b|"
                           r"@KafkaListener|@RabbitListener|@JmsListener|@GrpcService")
JVM_CLASS_ENTRY = re.compile(r"@(RestController|Controller|WebServlet|ServerEndpoint)\b")
CS_ENTRY_ATTR = re.compile(r"\[(Http(Get|Post|Put|Delete|Patch)|Route|ApiController)\b")
GO_ENTRY_PARAM = re.compile(r"http\.ResponseWriter|\*gin\.Context|echo\.Context|\*fiber\.Ctx|\*http\.Request")
JS_ROUTE = re.compile(r"^(app|router|server|fastify|api|routes?|express\(\))\.(get|post|put|patch|delete|all|use|route|"
                      r"handle|options)$")
JS_DECORATOR = re.compile(r"@(Get|Post|Put|Delete|Patch|All|MessagePattern|EventPattern)\(")
RUST_ENTRY_ATTR = re.compile(r"#\[(get|post|put|delete|patch|route|handler)\b")


def _text(node) -> str:
    return node.text.decode("utf-8", "replace") if node is not None else ""


def _norm(callee: str) -> str:
    new = callee.startswith("new ")
    c = re.sub(r"\s+", "", callee[4:] if new else callee)
    c = re.sub(r"<[^<>()]*>", "", c)  # generics
    c = re.sub(r"^(this|self)\.", "", c)
    return ("new " if new else "") + c.replace("?.", ".").replace("->", ".").replace("!!", "")


def _string_value(node) -> str | None:
    t = _text(node)
    if node.type == "template_string" and "${" in t:
        return None
    m = re.match(r'^[@$a-zA-Z]*("""|"|\'|`)(.*)\1$', t, re.S)
    return m.group(2) if m else None


def _strings_in(node, constants: dict, limit: int = 30) -> tuple[list[str], list[str]]:
    strings, tokens = [], []
    stack = [node]
    while stack and len(strings) + len(tokens) < limit:
        n = stack.pop()
        if n.type in STRING_TYPES:
            v = _string_value(n)
            if v is not None:
                strings.append(v)
            continue
        if n.type in ("identifier", "simple_identifier", "field_identifier") and n.parent is not None \
                and n.parent.type not in REF_TYPES:
            name = _text(n)
            if name in constants:
                strings.append(constants[name])
            else:
                tokens.append(name)
            continue
        if n.type in REF_TYPES and (n.parent is None or n.parent.type not in REF_TYPES):
            tokens.append(_norm(_text(n)))
            last = re.split(r"\.|::", _text(n))[-1]
            if last in constants:
                strings.append(constants[last])
        stack.extend(reversed(n.children))
    return strings, tokens


def _func_name(node) -> str | None:
    n = node.child_by_field_name("name")
    if n is not None:
        return _text(n)
    d = node.child_by_field_name("declarator")
    while d is not None:  # C/C++: function_definition -> function_declarator -> identifier
        if d.type in ("identifier", "field_identifier", "qualified_identifier", "destructor_name", "operator_name"):
            return re.split(r"::", _text(d))[-1]
        d = d.child_by_field_name("declarator")
    for c in node.children:  # kotlin
        if c.type in ("identifier", "simple_identifier"):
            return _text(c)
    return None


def _body(node):
    b = node.child_by_field_name("body")
    if b is None:
        for c in node.children:
            if c.type in ("function_body", "block", "compound_statement", "statement_block"):
                b = c
                break
    if b is not None and b.type == "function_body":
        b = next((c for c in b.children if c.type == "block"), None)
    if b is None:
        return None
    if b.child_count and _text(b.children[0]) == "{":
        return b.children[0].end_byte
    return None


def _preceding_text(node, max_siblings: int = 6) -> str:
    out, s = [], node.prev_sibling
    while s is not None and max_siblings:
        if s.type in ("decorator", "attribute_item", "attribute_list", "annotation", "marker_annotation", "modifiers",
                      "comment"):
            out.append(_text(s))
            s = s.prev_sibling
            max_siblings -= 1
            continue
        break
    return " ".join(out)


def _imports(node, lang: str, imports: dict) -> None:
    t = node.type
    if lang == "go" and t == "import_spec":
        path = _string_value(node.child_by_field_name("path")) or ""
        alias = node.child_by_field_name("name")
        imports[_text(alias) if alias is not None else path.rsplit("/", 1)[-1]] = path
    elif lang in ("java", "kotlin") and t in ("import_declaration", "import_header", "import"):
        m = re.search(r"import\s+(?:static\s+)?([\w.]+)(?:\s+as\s+(\w+))?", _text(node))
        if m and not m.group(1).endswith((".", "*")) and not re.search(r"\.\*", _text(node)):
            imports[m.group(2) or m.group(1).rsplit(".", 1)[-1]] = m.group(1)
    elif lang in ("javascript", "typescript", "tsx") and t == "import_statement":
        src = node.child_by_field_name("source")
        mod = (_string_value(src) or "").removeprefix("node:")
        for c in node.children:
            if c.type != "import_clause":
                continue
            for k in c.children:
                if k.type == "identifier":
                    imports[_text(k)] = mod
                elif k.type == "namespace_import":
                    ident = next((x for x in k.children if x.type == "identifier"), None)
                    if ident is not None:
                        imports[_text(ident)] = mod
                elif k.type == "named_imports":
                    for spec in k.children:
                        if spec.type == "import_specifier":
                            name, alias = spec.child_by_field_name("name"), spec.child_by_field_name("alias")
                            imports[_text(alias or name)] = f"{mod}.{_text(name)}"
    elif lang in ("javascript", "typescript", "tsx") and t == "variable_declarator":
        value = node.child_by_field_name("value")
        name = node.child_by_field_name("name")
        if value is None or name is None:
            return
        prop = ""
        if value.type == "member_expression":  # const EC = require("elliptic").ec
            prop = "." + _text(value.child_by_field_name("property"))
            value = value.child_by_field_name("object")
        if value is None or value.type != "call_expression" or _text(value.child_by_field_name("function")) != "require":
            return
        strings, _ = _strings_in(value.child_by_field_name("arguments"), {})
        if not strings:
            return
        mod = strings[0].removeprefix("node:") + prop
        if name.type == "identifier":
            imports[_text(name)] = mod
        elif name.type == "object_pattern":
            for p in name.children:
                if p.type == "shorthand_property_identifier_pattern":
                    imports[_text(p)] = f"{mod}.{_text(p)}"
                elif p.type == "pair_pattern":
                    imports[_text(p.child_by_field_name("value"))] = f"{mod}.{_text(p.child_by_field_name('key'))}"
    elif lang == "rust" and t == "use_declaration":
        body = re.sub(r"\s+", "", _text(node))[3:].rstrip(";")
        m = re.match(r"^(.*)::\{(.*)\}$", body)
        items = [f"{m.group(1)}::{x}" for x in m.group(2).split(",") if x] if m else [body]
        for it in items:
            path, _, alias = it.partition("as")
            path = path.strip(":")
            if path.endswith("::self"):
                path = path[:-6]
            imports[(alias or path.rsplit("::", 1)[-1])] = path
    elif lang == "csharp" and t == "using_directive":
        m = re.search(r"using\s+(\w+)\s*=\s*([\w.]+)", _text(node))
        if m:
            imports[m.group(1)] = m.group(2)


def _constant(node, lang: str, constants: dict) -> None:
    if node.type in ("variable_declarator", "const_spec", "var_spec", "const_item", "static_item",
                     "property_declaration", "init_declarator", "short_var_declaration"):
        name = node.child_by_field_name("name") or node.child_by_field_name("declarator")
        value = node.child_by_field_name("value")
        if name is None:
            ident = next((c for c in node.children if c.type in ("identifier", "variable_declaration")), None)
            name = ident.child_by_field_name("name") if ident is not None and ident.type == "variable_declaration" else ident
            if name is None and ident is not None:
                name = next((c for c in ident.children if c.type in ("identifier", "simple_identifier")), None)
        if value is None:
            value = next((c for c in node.children if c.type in STRING_TYPES or c.type == "expression_list"), None)
        if value is not None and value.type == "expression_list" and value.named_child_count == 1:
            value = value.named_children[0]
        if name is not None and value is not None and value.type in STRING_TYPES:
            v = _string_value(value)
            if v is not None:
                constants[re.sub(r"[*&\s]|\[.*", "", _text(name).split(",")[0])] = v


def _callee(node) -> str:
    t = node.type
    if t == "method_invocation":
        obj, name = node.child_by_field_name("object"), node.child_by_field_name("name")
        return (_text(obj) + "." if obj is not None else "") + _text(name)
    if t in ("object_creation_expression", "new_expression"):
        typ = node.child_by_field_name("type") or node.child_by_field_name("constructor")
        return "new " + _text(typ)
    fn = node.child_by_field_name("function")
    if fn is None:
        fn = next((c for c in node.children if c.is_named and c.type not in ARG_TYPES), None)
    return _text(fn)


def _args(node):
    a = node.child_by_field_name("arguments")
    if a is not None:
        return a
    return next((c for c in node.children if c.type in ARG_TYPES), None)


def resolve(callee: str, imports: dict) -> str:
    new = callee.startswith("new ")
    body = callee[4:] if new else callee
    sep = "::" if "::" in body else "."
    head, _, rest = body.partition(sep)
    if head in imports:
        body = imports[head] + (sep + rest if rest else "")
    return ("new " if new else "") + body


def extract(text: str, rel: str, lang: str) -> FileModel | None:
    if lang == "python":
        return python_model(text, rel)
    parser = _parser(lang)
    if parser is None:
        return None
    src = text.encode("utf-8", "replace")
    tree = parser.parse(src)
    m = FileModel(rel=rel, lang=lang, family=FAMILY[lang])

    # pass 1: imports + constants (resolution needs them before calls)
    stack = [tree.root_node]
    while stack:
        n = stack.pop()
        _imports(n, lang, m.imports)
        _constant(n, lang, m.constants)
        stack.extend(n.children)

    # pass 2: functions, calls, refs, entry points
    stack = [(tree.root_node, None, "", False)]
    while stack:
        n, func, cls, cls_entry = stack.pop()
        t = n.type
        if t in CLASS_TYPES:
            nm = n.child_by_field_name("name")
            cls = _text(nm) if nm is not None else cls
            cls_entry = bool(JVM_CLASS_ENTRY.search(_preceding_text(n) + " " + _text(
                n.child_by_field_name("modifiers") or n.children[0])) or CS_ENTRY_ATTR.search(_preceding_text(n)))
        fn_node = None
        if t in FUNC_TYPES:
            fn_node = n
        elif t == "variable_declarator" and (v := n.child_by_field_name("value")) is not None \
                and v.type in ("arrow_function", "function_expression", "function"):
            fn_node = n
        route = None
        if t in ("arrow_function", "function_expression", "function") and n.parent is not None \
                and n.parent.type == "arguments" and n.parent.parent is not None \
                and n.parent.parent.type == "call_expression" and JS_ROUTE.match(_norm(_callee(n.parent.parent))):
            fn_node, route = n, _norm(_callee(n.parent.parent))
        if fn_node is not None:
            name = f"<route {route}>" if route else (_func_name(fn_node) or "<anonymous>")
            decor = _preceding_text(fn_node) + " " + _text(fn_node.child_by_field_name("modifiers"))
            params = _text(fn_node.child_by_field_name("parameters") or fn_node.child_by_field_name("value"))
            entry = bool(route) or bool(
                (lang in ("java", "kotlin") and (JVM_ENTRY_ANN.search(decor + _text(fn_node)[:300]) or
                                                 (cls_entry and "public" in decor)))
                or (lang == "csharp" and CS_ENTRY_ATTR.search(decor + _text(fn_node)[:200]))
                or (lang == "go" and GO_ENTRY_PARAM.search(params[:300]))
                or (lang in ("javascript", "typescript", "tsx") and JS_DECORATOR.search(decor))
                or (lang == "rust" and RUST_ENTRY_ATTR.search(decor)))
            body_node = fn_node.child_by_field_name("value") if t == "variable_declarator" else fn_node
            func_obj = Func(name=name, qualname=f"{cls}.{name}" if cls else name,
                            start_line=fn_node.start_point[0] + 1, end_line=fn_node.end_point[0] + 1,
                            body_insert=_body(body_node), entry=entry)
            m.functions.append(func_obj)
            func = func_obj.qualname
        if t in CALL_TYPES:
            callee = _norm(_callee(n))
            if callee:
                args = _args(n)
                strings, tokens = _strings_in(args, m.constants) if args is not None else ([], [])
                m.calls.append(Call(callee=callee, resolved=resolve(callee, m.imports), line=n.start_point[0] + 1,
                                    func=func, strings=strings, tokens=tokens))
                if lang in ("javascript", "typescript", "tsx") and JS_ROUTE.match(callee) and args is not None:
                    m.entry_names.update(_text(a) for a in args.named_children if a.type == "identifier")
                if lang == "rust" and callee.rsplit("::", 1)[-1] in ("get", "post", "put", "delete", "patch"):
                    m.entry_names.update(x for x in tokens if re.match(r"^\w+$", x))
        if t in REF_TYPES and (n.parent is None or n.parent.type not in REF_TYPES) and \
                (n.parent is None or n.parent.type not in CALL_TYPES or n.parent.child_by_field_name("function") != n):
            m.refs.append((_norm(_text(n)), n.start_point[0] + 1))
        for c in reversed(n.children):
            stack.append((c, func, cls, cls_entry))

    # named handlers passed to route registrations are entry points
    for f in m.functions:
        if f.name in m.entry_names:
            f.entry = True
    return m


# --------------------------------------------------------------------------- python model (ast)
PY_ENTRY = re.compile(r"\b(app|router|bp|blueprint|api|route)\.(route|get|post|put|patch|delete|websocket)\b|"
                      r"\bapi_view\b|\b(get|post|put|delete)_mapping\b")


def python_model(text: str, rel: str) -> FileModel | None:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None
    m = FileModel(rel=rel, lang="python", family="python")
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                m.imports[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                m.imports[a.asname or a.name] = f"{node.module}.{a.name}"
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    m.constants[tgt.id] = node.value.value

    def dotted(n) -> str:
        if isinstance(n, ast.Name):
            return n.id
        if isinstance(n, ast.Attribute):
            return f"{dotted(n.value)}.{n.attr}"
        if isinstance(n, ast.Call):
            return dotted(n.func)
        return ""

    def visit(node, cls: str, func: str | None):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                visit(child, child.name, func)
                continue
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                body = child.body
                first = body[1] if (len(body) > 1 and isinstance(body[0], ast.Expr)
                                    and isinstance(getattr(body[0], "value", None), ast.Constant)
                                    and isinstance(body[0].value.value, str)) else body[0]
                decor = " ".join(ast.unparse(d) for d in child.decorator_list)
                q = f"{cls}.{child.name}" if cls else child.name
                m.functions.append(Func(name=child.name, qualname=q, start_line=child.lineno,
                                        end_line=child.end_lineno or child.lineno, body_insert=first.lineno,
                                        body_indent=" " * first.col_offset, entry=bool(PY_ENTRY.search(decor))))
                visit(child, cls, q)
                continue
            if isinstance(child, ast.Call):
                callee = dotted(child.func)
                if callee:
                    strings = [a.value for a in ast.walk(child) if isinstance(a, ast.Constant) and isinstance(a.value, str)]
                    arg_nodes = list(child.args) + [kw.value for kw in child.keywords]
                    tokens = [n.id for a in arg_nodes for n in ast.walk(a) if isinstance(n, ast.Name)]
                    strings += [m.constants[t] for t in tokens if t in m.constants]
                    m.calls.append(Call(callee=callee, resolved=resolve(callee, m.imports), line=child.lineno,
                                        func=func, strings=strings[:30], tokens=tokens[:30]))
            visit(child, cls, func)

    visit(tree, "", None)
    return m


# --------------------------------------------------------------------------- crypto API catalog
KEM_HINT = "Migrate key establishment to hybrid X25519MLKEM768 / ML-KEM-768 (FIPS 203)"
SIG_HINT = "Migrate signatures to ML-DSA-65 (FIPS 204); plan dual-signing during rollout"
PKE_HINT = "Replace RSA encryption with hybrid ML-KEM-768 + AES-256-GCM envelopes"
JWT_HINT = "Plan ML-DSA token signing (JOSE ML-DSA-65) with dual-published keys; upgrade the JWT library"
TLS_HINT = "Enable the hybrid X25519MLKEM768 group and require TLS 1.3"
SYM_HINT = "Grover / weak symmetric cipher: migrate to AES-256-GCM (CNSA 2.0) or ChaCha20-Poly1305"
HASH_HINT = "Weak / Grover-vulnerable hash: migrate to SHA-384 or SHA-512 (CNSA 2.0) or SHA3-256/384/512"
DRAFT_HINT = "Pre-standard PQC draft (not wire-compatible with FIPS 203/204/205): migrate to ML-KEM / ML-DSA / SLH-DSA"
PQ_DONE = "Quantum-safe (FIPS 203/204/205): keep, and track parameter-set policy"

PQ_RE = re.compile(r"(?i)ml[-_]?kem|ml[-_]?dsa|slh[-_]?dsa|fn[-_]?dsa|falcon|frodo|\bhqc\b|mceliece|\b(?:lms|hss|xmss)\b")
DRAFT_PQ_RE = re.compile(r"(?i)(?:x25519)?kyber\d*(?:draft\d*)?|\bdilithium\d*\b|sphincs\+?")
VULN_RE = re.compile(r"(?i)rsa|ecdsa|ecdh|^ec$|^ecc$|dsa|^dh$|diffie|x25519|x448|ed25519|ed448|eddsa|xdh|secp\d|"
                     r"prime\d{3}v1|^p-?\d{3}$|brainpool|curve25519|ecies")
WEAK_SYM_RE = re.compile(r"(?i)\b(?:aes[-_]?128|desede|3des|tripledes|rc4|arcfour|blowfish|rc2)\b|^des(?:/|$)")
WEAK_HASH_RE = re.compile(r"(?i)^(?:md5|sha[-_]?1)$|\b(?:md5|sha[-_]?1)\b")
JWT_ALG = re.compile(r"^(RS|ES|PS)(256|384|512)$|^EdDSA$")
_PQ_LEVEL = {"512": 1, "768": 3, "1024": 5, "44": 2, "65": 3, "87": 5, "128": 1, "192": 3, "256": 5}


@dataclass(frozen=True)
class Api:
    families: tuple
    pattern: re.Pattern
    algorithm: str            # "{1}" = regex group, "{arg}" = matching argument, else literal
    primitive: str
    exposure: str = "internal"
    ttl: int = 10
    hint: str = KEM_HINT
    arg: str = ""             # "" = none, "vuln" = an argument must be quantum-vulnerable, "pq" = must be PQC,
    #                           "any" = vulnerable -> finding, PQC -> safe asset, "sym" / "hash" = Grover checks
    level: int = 0            # > 0: the API itself is post-quantum


def _a(fams, rx, alg, prim, exp="internal", ttl=10, hint=KEM_HINT, arg="", level=0):
    return Api(tuple(fams.split(",")), re.compile(rx), alg, prim, exp, ttl, hint, arg, level)


CATALOG = [
    # ---------------------------------------------------------------- JVM (JCA, JJWT, Nimbus, Auth0, BouncyCastle, Tink)
    _a("jvm", r"(?:^|\.)(?:KeyPairGenerator|KeyFactory)\.getInstance$", "{arg}", "pke", arg="any"),
    _a("jvm", r"(?:^|\.)KeyAgreement\.getInstance$", "{arg}", "key-agree", arg="any"),
    _a("jvm", r"(?:^|\.)Signature\.getInstance$", "{arg}", "signature", hint=SIG_HINT, arg="any"),
    _a("jvm", r"(?:^|\.)Cipher\.getInstance$", "{arg}", "pke", "data_at_rest", 15, PKE_HINT, arg="vuln_or_sym"),
    _a("jvm", r"(?:^|\.)MessageDigest\.getInstance$", "{arg}", "hash", "internal", 5, HASH_HINT, arg="hash"),
    _a("jvm", r"(?:^|\.)KEM\.getInstance$", "{arg}", "kem", arg="any"),
    _a("jvm", r"^new (?:[\w.]+\.)?(RSAKeyGenParameterSpec|RSAPublicKeySpec|RSAPrivateKeySpec|RSAPrivateCrtKeySpec)$",
       "RSA", "pke"),
    _a("jvm", r"^new (?:[\w.]+\.)?ECGenParameterSpec$", "EC-{arg}", "pke", arg="vuln"),
    _a("jvm", r"(?:^|\.)Algorithm\.(RSA|ECDSA)(256|384|512)$", "JWT-{1}{2}", "signature", "external", 3, JWT_HINT),
    _a("jvm", r"^new (?:[\w.]+\.)?(RSASSASigner|RSASSAVerifier|RSAKeyGenerator|RSAEncrypter|RSADecrypter)$",
       "JOSE-RSA", "signature", "external", 3, JWT_HINT),
    _a("jvm", r"^new (?:[\w.]+\.)?(ECDSASigner|ECDSAVerifier|ECKeyGenerator|ECDHEncrypter|ECDHDecrypter|OctetKeyPairGenerator)$",
       "JOSE-EC", "signature", "external", 3, JWT_HINT),
    _a("jvm,cs", r"^new (?:[\w.]+\.)?(RsaKeyPairGenerator|RSAKeyPairGenerator|RsaEngine|RSAEngine|OaepEncoding|OAEPEncoding|"
       r"RsaDigestSigner|RSADigestSigner|PssSigner|PSSSigner)$", "RSA", "pke", hint=PKE_HINT),
    _a("jvm,cs", r"^new (?:[\w.]+\.)?(ECKeyPairGenerator|ECDHBasicAgreement|ECDHCBasicAgreement|ECDsaSigner|"
       r"DSAKeyPairGenerator|DsaKeyPairGenerator|Ed25519KeyPairGenerator|Ed25519Signer|X25519Agreement|"
       r"X25519KeyPairGenerator)$", "BC-{1}", "key-agree"),
    _a("jvm,cs", r"^new (?:[\w.]+\.)?(MLKEMKeyPairGenerator|MLKemKeyPairGenerator|MLKEMGenerator|MLKemGenerator|"
       r"MLKEMExtractor|MLKemExtractor)$", "{1}", "kem", hint=PQ_DONE, level=3),
    _a("jvm,cs", r"^new (?:[\w.]+\.)?(MLDSASigner|MLDsaSigner|MLDSAKeyPairGenerator|MLDsaKeyPairGenerator|"
       r"SLHDSASigner|SlhDsaSigner|LMSSigner|HSSSigner|XMSSSigner)$", "{1}", "signature", hint=PQ_DONE, level=3),
    _a("jvm", r"(?:^|\.)KeyTemplates\.get$", "Tink-{arg}", "pke", arg="vuln"),
    _a("jvm", r"(?:^|\.)NimbusJwtDecoder\.withPublicKey$", "JWT-RSA", "signature", "external", 3, JWT_HINT),
    _a("jvm", r"(?:^|\.)RsaKeyConverters\.\w+$", "RSA", "pke"),
    # ---------------------------------------------------------------- Go
    _a("go", r"(?:^|[/.])rsa\.(GenerateKey|GenerateMultiPrimeKey)$", "RSA", "pke"),
    _a("go", r"(?:^|[/.])rsa\.(EncryptOAEP|EncryptPKCS1v15|DecryptOAEP|DecryptPKCS1v15)$", "RSA-{1}", "pke",
       "data_at_rest", 15, PKE_HINT),
    _a("go", r"(?:^|[/.])rsa\.(SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS)$", "RSA-{1}", "signature", hint=SIG_HINT),
    _a("go", r"(?:^|[/.])ecdsa\.(GenerateKey|Sign|SignASN1|Verify|VerifyASN1)$", "ECDSA", "signature", hint=SIG_HINT),
    _a("go", r"(?:^|[/.])ecdh\.(P256|P384|P521|X25519)$", "ECDH-{1}", "key-agree"),
    _a("go", r"(?:^|[/.])ed25519\.(GenerateKey|Sign|NewKeyFromSeed)$", "Ed25519", "signature", hint=SIG_HINT),
    _a("go", r"(?:^|[/.])dsa\.(GenerateKey|GenerateParameters|Sign)$", "DSA", "signature", hint=SIG_HINT),
    _a("go", r"(?:^|[/.])elliptic\.(P224|P256|P384|P521)$", "ECC-{1}", "pke"),
    _a("go", r"(?:^|[/.])curve25519\.(X25519|ScalarMult|ScalarBaseMult)$", "X25519", "key-agree"),
    _a("go", r"(?:^|[/.])box\.(GenerateKey|Seal|Open|Precompute)$", "NaCl-box-X25519", "key-agree"),
    _a("go", r"^crypto/x509\.(CreateCertificate|CreateCertificateRequest)$", "X509-{1}", "signature", "internal", 5,
       "Certificates are signed with a classical key; plan ML-DSA/composite issuance once your CA supports it"),
    _a("go", r"(?:^|[/.])ssh\.(NewSignerFromKey|NewSignerFromSigner|ParsePrivateKey|ParsePrivateKeyWithPassphrase)$",
       "SSH-key", "signature", "internal", 5, "SSH keys/host keys are classical; enable mlkem768x25519 KEX"),
    _a("go", r"(?:^|[/.])(md5|sha1)\.(New|Sum)$", "{1}", "hash", "internal", 5, HASH_HINT),
    _a("go", r"(?:^|[/.])des\.(NewCipher|NewTripleDESCipher)$", "DES-{1}", "block-cipher", "data_at_rest", 10, SYM_HINT),
    _a("go", r"(?:^|[/.])rc4\.NewCipher$", "RC4", "stream-cipher", "data_at_rest", 10, SYM_HINT),
    _a("go", r"(?:^|[/.])mlkem\.(GenerateKey|NewEncapsulationKey|NewDecapsulationKey)(768|1024)$", "ML-KEM-{2}", "kem",
       hint=PQ_DONE, level=3),
    _a("go", r"(?:^|[/.])(mlkem768|mlkem1024)\.\w+$", "{1}", "kem", hint=PQ_DONE, level=3),
    _a("go", r"(?:^|[/.])(mldsa44|mldsa65|mldsa87)\.\w+$", "{1}", "signature", hint=PQ_DONE, level=3),
    # ---------------------------------------------------------------- JavaScript / TypeScript
    _a("js", r"(?:^|\.)crypto\.(generateKeyPair|generateKeyPairSync)$", "{arg}", "pke", arg="any"),
    _a("js", r"(?:^|\.)(createDiffieHellman|getDiffieHellman|createDiffieHellmanGroup)$", "DH", "key-agree"),
    _a("js", r"(?:^|\.)createECDH$", "ECDH", "key-agree"),
    _a("js", r"(?:^|\.)crypto\.(publicEncrypt|privateDecrypt|privateEncrypt|publicDecrypt)$", "RSA-{1}", "pke",
       "data_at_rest", 15, PKE_HINT),
    _a("js", r"(?:^|\.)crypto\.(createSign|createVerify)$", "{arg}", "signature", hint=SIG_HINT, arg="vuln"),
    _a("js", r"(?:^|\.)crypto\.(createCipheriv|createDecipheriv)$", "{arg}", "block-cipher", "data_at_rest", 10,
       SYM_HINT, arg="sym"),
    _a("js", r"(?:^|\.)crypto\.createHash$", "{arg}", "hash", "internal", 5, HASH_HINT, arg="hash"),
    _a("js", r"(?:^|\.)subtle\.(generateKey|importKey|sign|verify|encrypt|decrypt|deriveKey|deriveBits|wrapKey|unwrapKey)$",
       "WebCrypto-{arg}", "pke", arg="any"),
    _a("js", r"(?:^|\.)pki\.rsa\.(generateKeyPair|setPublicKey|setPrivateKey)$", "RSA", "pke"),
    _a("js", r"^new node-rsa$", "RSA", "pke"),
    _a("js", r"^new elliptic\.(ec|eddsa)$", "ECC-{arg}", "signature", hint=SIG_HINT, arg="vuln"),
    _a("js", r"^tweetnacl\.(box|scalarMult)(\.\w+)?$", "NaCl-box-X25519", "key-agree"),
    _a("js", r"^tweetnacl\.sign(\.\w+)?$", "Ed25519", "signature", hint=SIG_HINT),
    _a("js", r"^@noble/curves/[\w/.-]*?\.(secp256k1|p256|p384|p521|ed25519|ed448|x25519|x448)\.\w+(\.\w+)?$", "{1}",
       "signature", hint=SIG_HINT),
    _a("js", r"^openpgp\.(generateKey|encrypt|sign)$", "OpenPGP-{arg}", "pke", "data_at_rest", 15, PKE_HINT, arg="vuln"),
    _a("js", r"^@noble/post-quantum/[\w/.-]*?\.(ml_kem\d+)\.\w+$", "{1}", "kem", hint=PQ_DONE, level=3),
    _a("js", r"^@noble/post-quantum/[\w/.-]*?\.(ml_dsa\d+|slh_dsa\w+)\.\w+$", "{1}", "signature", hint=PQ_DONE, level=3),
    # ---------------------------------------------------------------- C#
    _a("cs", r"(?:^|\.)(RSA|ECDsa|ECDiffieHellman|DSA)\.Create$", "{1}", "pke"),
    _a("cs", r"(?:^|\.)(MD5|SHA1)\.Create$", "{1}", "hash", "internal", 5, HASH_HINT),
    _a("cs", r"(?:^|\.)(DES|TripleDES|RC2)\.Create$", "{1}", "block-cipher", "data_at_rest", 10, SYM_HINT),
    _a("cs", r"^new (?:[\w.]+\.)?(RSACryptoServiceProvider|DSACryptoServiceProvider|RSACng|ECDsaCng|ECDiffieHellmanCng|"
       r"RSAOpenSsl|ECDsaOpenSsl)$", "{1}", "pke"),
    _a("cs", r"\.(GetRSAPrivateKey|GetRSAPublicKey|GetECDsaPrivateKey|GetECDsaPublicKey|GetECDiffieHellmanPrivateKey)$",
       "X509-{1}", "signature", "internal", 5, SIG_HINT),
    _a("cs", r"^new (?:[\w.]+\.)?(RsaSecurityKey|ECDsaSecurityKey)$", "JWT-{1}", "signature", "external", 3, JWT_HINT),
    _a("cs", r"(?:^|\.)(MLKem)\.\w+$", "{1}", "kem", hint=PQ_DONE, level=3),
    _a("cs", r"(?:^|\.)(MLDsa|SlhDsa|CompositeMLDsa)\.\w+$", "{1}", "signature", hint=PQ_DONE, level=3),
    # ---------------------------------------------------------------- Rust
    _a("rust", r"(?:^|::)(?:rsa::)?(RsaPrivateKey|RsaPublicKey)::\w+$", "RSA", "pke"),
    _a("rust", r"(?:^|::)(?:rsa::)?(Oaep|Pkcs1v15Encrypt)::\w+$", "RSA-{1}", "pke", "data_at_rest", 15, PKE_HINT),
    _a("rust", r"^(p256|p384|p521|k256)::.*::\w+$", "ECC-{1}", "signature", hint=SIG_HINT),
    _a("rust", r"^ed25519_dalek::.*::\w+$", "Ed25519", "signature", hint=SIG_HINT),
    _a("rust", r"^x25519_dalek::.*::\w+$", "X25519", "key-agree"),
    _a("rust", r"(?:^|::)(RsaKeyPair|EcdsaKeyPair|Ed25519KeyPair)::\w+$", "ring-{1}", "signature", hint=SIG_HINT),
    _a("rust", r"(?:^|::)EphemeralPrivateKey::generate$", "ring-ECDH-{arg}", "key-agree", arg="vuln"),
    _a("rust", r"(?:^|::)EncodingKey::from_(rsa|ec|ed)_\w+$", "JWT-{1}", "signature", "external", 3, JWT_HINT),
    _a("rust", r"(?:^|::)(Rsa|EcKey|Dsa|Dh)::(generate|private_key_from_pem|public_key_from_pem)\w*$", "OpenSSL-{1}", "pke"),
    _a("rust", r"(?:^|::)PKey::generate_(ed25519|x25519|ed448|x448)$", "{1}", "key-agree"),
    _a("rust", r"(?:^|::)(Md5|Sha1)::(new|digest)$", "{1}", "hash", "internal", 5, HASH_HINT),
    _a("rust", r"(?:^|::)(Aes128|Aes128Gcm|Aes128Cbc)::\w+$", "AES-128", "block-cipher", "data_at_rest", 10, SYM_HINT),
    _a("rust", r"(?:^|::)(MlKem512|MlKem768|MlKem1024)(Params)?::\w+$", "{1}", "kem", hint=PQ_DONE, level=3),
    _a("rust", r"(?:^|::)(MlDsa44|MlDsa65|MlDsa87)(Params)?::\w+$", "{1}", "signature", hint=PQ_DONE, level=3),
    # ---------------------------------------------------------------- C / C++ (OpenSSL, mbedTLS, wolfSSL, libsodium, liboqs)
    _a("c", r"^(RSA_generate_key_ex|RSA_generate_key|RSA_new|RSA_public_encrypt|RSA_private_decrypt|RSA_sign|RSA_verify)$",
       "RSA", "pke", hint=PKE_HINT),
    _a("c", r"^(EC_KEY_new_by_curve_name|EC_KEY_generate_key|ECDH_compute_key)$", "ECC", "key-agree"),
    _a("c", r"^(ECDSA_sign|ECDSA_do_sign)$", "ECDSA", "signature", hint=SIG_HINT),
    _a("c", r"^(DH_generate_key|DH_compute_key|DH_new)$", "DH", "key-agree"),
    _a("c", r"^(DSA_generate_key|DSA_sign)$", "DSA", "signature", hint=SIG_HINT),
    _a("c", r"^(EVP_PKEY_CTX_new_id|EVP_PKEY_CTX_new_from_name|EVP_PKEY_Q_keygen|EVP_PKEY_keygen_init)$", "EVP-{arg}",
       "pke", arg="any"),
    _a("c", r"^EVP_PKEY_CTX_set_rsa_keygen_bits$", "RSA", "pke"),
    _a("c", r"^(SSL_CTX_set1_groups_list|SSL_set1_groups_list|SSL_CTX_set1_curves_list|SSL_set1_curves_list)$",
       "TLS-groups:{arg}", "key-agree", "external", 10, TLS_HINT, arg="groups"),
    _a("c", r"^(EVP_aes_128_\w+)$", "AES-128", "block-cipher", "data_at_rest", 10, SYM_HINT),
    _a("c", r"^(EVP_des_\w+|EVP_rc4\w*)$", "{1}", "block-cipher", "data_at_rest", 10, SYM_HINT),
    _a("c", r"^(EVP_md5|EVP_sha1|MD5_Init|SHA1_Init)$", "{1}", "hash", "internal", 5, HASH_HINT),
    _a("c", r"^(mbedtls_rsa_gen_key|mbedtls_ecdsa_genkey|mbedtls_ecdh_gen_public|mbedtls_ecp_gen_key|"
       r"wc_MakeRsaKey|wc_ecc_make_key|wc_RsaPublicEncrypt|wc_ecc_sign_hash|wc_curve25519_make_key|wc_ed25519_make_key)$",
       "{1}", "pke"),
    _a("c", r"^(crypto_box_keypair|crypto_box_easy|crypto_kx_keypair|crypto_scalarmult)$", "libsodium-X25519",
       "key-agree"),
    _a("c", r"^(crypto_sign_keypair|crypto_sign_detached|crypto_sign)$", "libsodium-Ed25519", "signature",
       hint=SIG_HINT),
    _a("c", r"^OQS_KEM_new$", "{arg}", "kem", hint=PQ_DONE, arg="pq"),
    _a("c", r"^OQS_SIG_new$", "{arg}", "signature", hint=PQ_DONE, arg="pq"),
    # ---------------------------------------------------------------- Python (cryptography, PyCryptodome, PyNaCl, paramiko, pyOpenSSL, rsa, ecdsa, hashlib, oqs)
    _a("python", r"(?:^|\.)(X25519|X448)PrivateKey\.generate$", "{1}", "key-agree"),
    _a("python", r"(?:^|\.)(Ed25519|Ed448)PrivateKey\.generate$", "{1}", "signature", hint=SIG_HINT),
    _a("python", r"(?:^|\.)(?:Crypto|Cryptodome)\.PublicKey\.(RSA|ECC|DSA)\.generate$", "{1}", "pke"),
    _a("python", r"(?:^|\.)(?:Crypto|Cryptodome)\.Cipher\.PKCS1_(OAEP|v1_5)\.new$", "RSA-PKCS1-{1}", "pke",
       "data_at_rest", 15, PKE_HINT),
    _a("python", r"(?:^|\.)(?:Crypto|Cryptodome)\.Cipher\.(DES|DES3|ARC4)\.new$", "{1}", "block-cipher",
       "data_at_rest", 10, SYM_HINT),
    _a("python", r"(?:^|\.)nacl\.public\.(PrivateKey\.generate|Box|SealedBox)$", "NaCl-X25519", "key-agree"),
    _a("python", r"(?:^|\.)nacl\.signing\.SigningKey\.generate$", "Ed25519", "signature", hint=SIG_HINT),
    _a("python", r"(?:^|\.)paramiko\.(RSAKey|ECDSAKey|Ed25519Key|DSSKey)\.generate$", "SSH-{1}", "signature",
       "internal", 5, SIG_HINT),
    _a("python", r"(?:^|\.)OpenSSL\.crypto\.PKey\.generate_key$", "PyOpenSSL-Key", "pke"),
    _a("python", r"(?:^|\.)rsa\.newkeys$", "RSA", "pke"),
    _a("python", r"(?:^|\.)ecdsa\.SigningKey\.generate$", "ECDSA", "signature", hint=SIG_HINT),
    _a("python", r"(?:^|\.)hashlib\.(md5|sha1)$", "{1}", "hash", "internal", 5, HASH_HINT),
    _a("python", r"(?:^|\.)hashlib\.new$", "{arg}", "hash", "internal", 5, HASH_HINT, arg="hash"),
    _a("python", r"(?:^|\.)hashes\.(MD5|SHA1)$", "{1}", "hash", "internal", 5, HASH_HINT),
    _a("python", r"(?:^|\.)algorithms\.(TripleDES|ARC4|Blowfish)$", "{1}", "block-cipher", "data_at_rest", 10, SYM_HINT),
    _a("python", r"(?:^|\.)oqs\.KeyEncapsulation$", "{arg}", "kem", hint=PQ_DONE, arg="pq"),
    _a("python", r"(?:^|\.)oqs\.Signature$", "{arg}", "signature", hint=PQ_DONE, arg="pq"),
]
# Member references that pin an algorithm without a call (JWT / TLS constants)
REF_RULES = [
    (re.compile(r"(?:SignatureAlgorithm|JWSAlgorithm|Jwts\.SIG|SigningMethod|jose|Algorithm|SecurityAlgorithms)"
                r"(?:\.|::)?(RS|ES|PS)(256|384|512)\b"), "JWT-{1}{2}", "signature", "external", 3, JWT_HINT, 0),
    (re.compile(r"SecurityAlgorithms\.(RsaSha\d+|EcdsaSha\d+|RsaSsaPssSha\d+|RsaOAEP\w*)\b"), "JWT-{1}", "signature",
     "external", 3, JWT_HINT, 0),
    (re.compile(r"(?:^|\.)tls\.(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)$"), "{1}", "key-agree", "external",
     10, PQ_DONE, 3),
    (re.compile(r"(?:^|::)signature::(RSA_PKCS1_\w+|RSA_PSS_\w+|ECDSA_P\d+_\w+|ED25519)$"), "ring-{1}", "signature",
     "internal", 5, SIG_HINT, 0),
]


def _pq_level(name: str) -> int:
    u = name.upper()
    if any(k in u for k in ("LMS", "HSS", "XMSS")):
        return 5
    # SLH-DSA / HQC use 128/192/256; avoid matching SHA2/SHAKE256 hash prefix by checking after the dash
    if "SLH" in u or "HQC" in u:
        m = re.search(r"[-_](128|192|256)(?!\d)", u)
        return _PQ_LEVEL.get(m.group(1), 3) if m else 3
    m = re.search(r"(512|768|1024|44|65|87)(?!\d)", u)
    return _PQ_LEVEL.get(m.group(1), 3) if m else 3


def _clean(v: str) -> str:
    return re.sub(r"^(EVP_PKEY_|NID_|OQS_KEM_alg_|OQS_SIG_alg_|KeyPair\.)", "", v).strip()


CANON = {"rsa": "RSA", "ec": "EC", "ecdsa": "ECDSA", "ecdh": "ECDH", "dsa": "DSA", "dh": "DH", "ed": "EdDSA",
         "ed25519": "Ed25519", "ed448": "Ed448", "x25519": "X25519", "x448": "X448", "rsa-pss": "RSA-PSS",
         "rsassa-pkcs1-v1_5": "RSASSA-PKCS1-v1_5", "rsa-oaep": "RSA-OAEP", "ecc": "ECC",
         "md5": "MD5", "sha1": "SHA-1", "sha-1": "SHA-1", "rc4": "RC4", "des": "DES", "des3": "3DES",
         "tripledes": "3DES", "desede": "3DES", "arc4": "RC4", "arcfour": "RC4", "aes-128-gcm": "AES-128-GCM",
         "aes-128-cbc": "AES-128-CBC", "aes-128-ctr": "AES-128-CTR", "aes-128-ecb": "AES-128-ECB"}


def _fmt(template: str, m: re.Match, arg: str = "") -> str:
    out = template.replace("{arg}", CANON.get(arg.lower(), arg))
    for i, g in enumerate(m.groups(), 1):
        out = out.replace("{%d}" % i, CANON.get((g or "").lower(), g or ""))
    return out


def match_calls(model: FileModel, lines: list[str]) -> list[CryptoFinding]:
    findings: list[CryptoFinding] = []
    seen: set = set()

    def add(line, alg, prim, exp, ttl, hint, level, detector):
        key = (line, alg)
        if key in seen:
            return
        seen.add(key)
        fam = re.sub(r"[^a-z0-9]", "", re.split(r"[-_:]", alg.lower().replace("ml_", "ml").replace("ml-", "ml"))[0]) or "crypto"
        detector = f"sem-{model.lang}-{fam[:24]}-{prim}"
        findings.append(CryptoFinding(
            source=f"code:{model.lang}", location=f"{model.rel}:{line}", algorithm=alg, primitive=prim,
            nist_quantum_level=level, exposure=exp, data_ttl_years=ttl, remediation_hint=hint,
            detector=detector, evidence=lines[line - 1].strip()[:200] if 0 < line <= len(lines) else ""))

    for c in model.calls:
        values = [v for v in c.strings + [_clean(t.rsplit(".", 1)[-1].rsplit("::", 1)[-1]) for t in c.tokens] if v]
        for api in CATALOG:
            if model.family not in api.families:
                continue
            m = api.pattern.search(c.resolved) or api.pattern.search(c.callee)
            if not m:
                continue
            det = f"sem-{model.lang}:{re.sub(r'^new ', 'new:', c.callee.rsplit('.', 1)[-1].rsplit('::', 1)[-1])}"
            if api.level:
                alg_name = _fmt(api.algorithm, m)
                add(c.line, alg_name, api.primitive, api.exposure, api.ttl, PQ_DONE,
                    _pq_level(alg_name), det)
            elif api.arg == "":
                add(c.line, _fmt(api.algorithm, m), api.primitive, api.exposure, api.ttl, api.hint, 0, det)
            elif api.arg == "groups":
                for v in c.strings:
                    if PQ_RE.search(v):
                        add(c.line, _fmt(api.algorithm, m, v), api.primitive, api.exposure, api.ttl, PQ_DONE,
                            _pq_level(v), det)
                    elif DRAFT_PQ_RE.search(v):
                        add(c.line, f"Draft-{_fmt(api.algorithm, m, v)}", api.primitive, api.exposure, api.ttl,
                            DRAFT_HINT, 0, det)
                    else:
                        add(c.line, _fmt(api.algorithm, m, v), api.primitive, api.exposure, api.ttl, api.hint, 0, det)
                    break
            elif api.arg == "sym":
                for v in values:
                    if WEAK_SYM_RE.search(v):
                        add(c.line, _fmt(api.algorithm, m, v), "block-cipher", api.exposure, api.ttl, SYM_HINT, 0, det)
                        break
            elif api.arg == "hash":
                for v in values:
                    if WEAK_HASH_RE.search(v):
                        add(c.line, _fmt(api.algorithm, m, v), "hash", api.exposure, api.ttl, HASH_HINT, 0, det)
                        break
            elif api.arg == "vuln_or_sym":
                for v in values:
                    v = _clean(v)
                    if not PQ_RE.search(v) and VULN_RE.search(v):
                        add(c.line, _fmt(api.algorithm, m, v), api.primitive, api.exposure, api.ttl, api.hint, 0, det)
                        break
                    if WEAK_SYM_RE.search(v):
                        add(c.line, _fmt(api.algorithm, m, v), "block-cipher", api.exposure, api.ttl, SYM_HINT, 0, det)
                        break
            else:
                for v in values:
                    v = _clean(v)
                    if DRAFT_PQ_RE.search(v) and api.arg in ("any", "pq"):
                        add(c.line, f"Draft-{_fmt(api.algorithm, m, v)}", api.primitive, api.exposure, api.ttl,
                            DRAFT_HINT, 0, det)
                        break
                    if PQ_RE.search(v) and api.arg in ("any", "pq"):
                        add(c.line, _fmt(api.algorithm, m, v), api.primitive, api.exposure, api.ttl, PQ_DONE,
                            _pq_level(v), det)
                        break
                    if not PQ_RE.search(v) and VULN_RE.search(v) and api.arg in ("any", "vuln"):
                        add(c.line, _fmt(api.algorithm, m, v), api.primitive, api.exposure, api.ttl, api.hint, 0, det)
                        break
            break
        # Universal: a JWT/JOSE algorithm passed to any call (jsonwebtoken, jose, PyJWT, golang-jwt options, ...)
        for v in c.strings:
            if JWT_ALG.match(v):
                add(c.line, f"JWT-{v}", "signature", "external", 3, JWT_HINT, 0, f"sem-{model.lang}:jwt-alg")
    for text, line in model.refs:
        for rx, alg, prim, exp, ttl, hint, level in REF_RULES:
            m = rx.search(text)
            if m:
                alg_name = _fmt(alg, m)
                lvl = _pq_level(alg_name) if level else 0
                add(line, alg_name, prim, exp, ttl, hint, lvl, f"sem-{model.lang}:ref")
                break
    return findings


def scan_semantic(text: str, rel: str, lang: str) -> tuple[list[CryptoFinding], FileModel | None]:
    """Semantic findings + the file model (for reachability tracing and mutation)."""
    model = extract(text, rel, lang)
    if model is None:
        return [], None
    return match_calls(model, text.splitlines()), model


# --------------------------------------------------------------------------- reachability (wrapper tracing)
STOP_NAMES = {"new", "get", "set", "init", "run", "main", "close", "open", "read", "write", "toString", "String",
              "equals", "hashCode", "apply", "call", "build", "handle", "execute", "process", "update", "save", "load",
              "Dispose", "__init__", "constructor", "<anonymous>", "Error", "len", "make", "append", "print", "log"}
MAX_DEPTH, MAX_CALLERS = 6, 25


def trace_reachability(models: dict[str, FileModel], findings: list[CryptoFinding]) -> None:
    """Trace each finding's enclosing function back through in-repo callers (by name, per language family).

    Annotates finding.context with `wrapped_by` (the function holding the primitive), `callers` and
    `entry_points`; a primitive reachable from an HTTP/RPC handler is re-rated to external exposure.
    """
    defs: dict[tuple, list] = defaultdict(list)
    for rel, m in models.items():
        for f in m.functions:
            defs[(m.family, f.name)].append((rel, f))
    callers_of: dict[tuple, list] = defaultdict(list)
    for rel, m in models.items():
        fn_by_q = {f.qualname: f for f in m.functions}
        for c in m.calls:
            simple = re.split(r"\.|::", c.callee.removeprefix("new "))[-1]
            if simple in STOP_NAMES or (m.family, simple) not in defs or len(defs[(m.family, simple)]) > 5:
                continue
            caller = fn_by_q.get(c.func) if c.func else None
            callers_of[(m.family, simple)].append((rel, caller, c.line))

    for f in findings:
        file = re.sub(r":\d+$", "", f.location)
        m = models.get(file)
        if m is None or f.nist_quantum_level:
            continue
        line = int(f.location.rsplit(":", 1)[1]) if re.search(r":\d+$", f.location) else 0
        holder = m.enclosing(line)
        if holder is None:
            continue
        f.context["wrapped_by"] = f"{holder.qualname} ({file}:{holder.start_line})"
        seen, queue, callers, entries = {holder.name}, deque([(holder.name, 0)]), [], []
        if holder.entry:
            entries.append(f"{holder.qualname} ({file}:{holder.start_line})")
        while queue and len(callers) < MAX_CALLERS:
            name, depth = queue.popleft()
            if depth >= MAX_DEPTH:
                continue
            for rel, caller, cline in callers_of.get((m.family, name), []):
                label = f"{caller.qualname if caller else '<module>'} ({rel}:{cline})"
                if label not in callers:
                    callers.append(label)
                if caller and caller.entry:
                    entries.append(label)
                if caller and caller.name not in seen:
                    seen.add(caller.name)
                    queue.append((caller.name, depth + 1))
        f.context["callers"] = callers[:MAX_CALLERS]
        f.context["entry_points"] = entries[:10]
        if entries:
            f.context["reachability"] = f"reachable from entry point {entries[0]}"
            if f.exposure != "external":
                f.context["exposure_upgraded_from"] = f.exposure
                f.exposure = "external"
        elif callers:
            f.context["reachability"] = f"internal: {len(callers)} caller(s), no HTTP/RPC entry point found"
        else:
            f.context["reachability"] = "no in-repo callers found"


# --------------------------------------------------------------------------- mutation (test-oracle proof)
MUTATION = {
    "go": 'panic("pqc-mutation")\n',
    "java": 'if (System.nanoTime() > 0) throw new RuntimeException("pqc-mutation");\n',
    "kotlin": 'if (System.nanoTime() > 0) throw RuntimeException("pqc-mutation")\n',
    "javascript": 'if (Date.now() > 0) throw new Error("pqc-mutation");\n',
    "typescript": 'if (Date.now() > 0) throw new Error("pqc-mutation");\n',
    "tsx": 'if (Date.now() > 0) throw new Error("pqc-mutation");\n',
    "csharp": 'if (System.DateTime.Now.Ticks > 0) throw new System.Exception("pqc-mutation");\n',
    "rust": 'if std::time::SystemTime::now() > std::time::UNIX_EPOCH { panic!("pqc-mutation"); }\n',
    "c": "{ static const char *pqc_m = \"pqc-mutation\"; (void)pqc_m; __builtin_trap(); }\n",
    "cpp": "{ static const char *pqc_m = \"pqc-mutation\"; (void)pqc_m; __builtin_trap(); }\n",
}


def mutate(text: str, rel: str, line: int) -> tuple[str, str] | None:
    """Make the code at `line` fail when executed. Returns (mutated_text, scope) with scope "function" (the
    enclosing function throws on entry) or "file" (module import fails); None if the language is unsupported."""
    ext = "." + rel.rsplit(".", 1)[-1].lower() if "." in rel else ""
    lang = EXT_LANG.get(ext)
    if lang is None:
        return None
    model = extract(text, rel, lang)
    func = model.enclosing(line) if model else None
    if lang == "python":
        lines = text.splitlines(keepends=True)
        if func and func.body_insert:
            i = func.body_insert - 1
            lines.insert(i, f'{func.body_indent}raise RuntimeError("pqc-mutation")\n')
            return "".join(lines), "function"
        return 'raise RuntimeError("pqc-mutation")\n' + text, "file"
    if func and func.body_insert is not None:
        b = text.encode("utf-8")
        return (b[:func.body_insert] + b"\n" + MUTATION[lang].encode() + b[func.body_insert:]).decode("utf-8"), "function"
    return text + "\n#error pqc-mutation\n" if lang in ("c", "cpp") else text + "\n}} pqc-mutation {{\n", "file"
