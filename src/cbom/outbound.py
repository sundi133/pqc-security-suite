"""Outbound dependency discovery: the third-party and internal endpoints this code talks to.

Your quantum exposure includes every TLS connection your services *originate*: payment processors,
identity providers, partner APIs, internal services. If the far end is classical, the session is
harvestable no matter how well your own edge is configured. This extracts those hosts from code
and configuration so the Red-Teamer can probe them (with operator opt-in) and the plan can list them.
"""
from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path

URL_RE = re.compile(r"\b(https|wss|grpcs|smtps|ldaps|imaps|postgres(?:ql)?|mysql|ssh|mqtts|amqps|rediss)://"
                    r"(?:[^\s/@\"'`<>]+@)?([A-Za-z0-9.-]+\.[A-Za-z]{2,63}|\[[0-9a-fA-F:]+\])(?::(\d{1,5}))?",
                    re.I)
IGNORED_HOSTS = re.compile(
    r"(^|\.)(example\.(com|org|net)|example|test|invalid|localhost|local|internal\.test|"
    r"w3\.org|xmlsoap\.org|json-schema\.org|schema\.org|apache\.org|openxmlformats\.org|"
    r"github\.com|githubusercontent\.com|gitlab\.com|bitbucket\.org|stackoverflow\.com|"
    r"wikipedia\.org|readthedocs\.io|python\.org|npmjs\.(com|org)|pypi\.org|maven\.org|golang\.org|go\.dev|"
    r"mozilla\.org|creativecommons\.org|opensource\.org|gnu\.org|ietf\.org|rfc-editor\.org|"
    r"shields\.io|badge\.fury\.io|travis-ci\.(org|com)|codecov\.io|docker\.com|docker\.io)$", re.I)
SCANNED_SUFFIXES = {".py", ".java", ".kt", ".go", ".js", ".mjs", ".ts", ".tsx", ".jsx", ".cs", ".rs", ".rb", ".php",
                    ".c", ".cc", ".cpp", ".h", ".yaml", ".yml", ".json", ".toml", ".ini", ".conf", ".cfg",
                    ".properties", ".env", ".tf", ".hcl", ".xml", ".scala", ".swift"}
_COMMENT = ("#", "//", "*", "/*", "<!--", "--")


def scan_outbound(text: str, rel: str) -> list[dict]:
    hits = []
    for no, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith(_COMMENT) or "://" not in line:
            continue
        for m in URL_RE.finditer(line):
            host = m.group(2).lower().strip("[]").rstrip(".")
            if IGNORED_HOSTS.search(host) or "{" in host or "$" in host:
                continue
            hits.append({"scheme": m.group(1).lower(), "host": host, "port": int(m.group(3)) if m.group(3) else None,
                         "location": f"{rel}:{no}"})
    return hits


def is_outbound_candidate(path: Path, rel: str) -> bool:
    parts = Path(rel).parts
    if any(p in {"test", "tests", "__tests__", "spec", "docs", "examples", "fixtures"} for p in parts[:-1]):
        return False
    return path.suffix.lower() in SCANNED_SUFFIXES or path.name.startswith(".env")


def summarize(hits: list[dict], limit: int = 200) -> dict:
    agg: dict[str, dict] = defaultdict(lambda: {"schemes": set(), "ports": set(), "locations": []})
    for h in hits:
        a = agg[h["host"]]
        a["schemes"].add(h["scheme"])
        if h["port"]:
            a["ports"].add(h["port"])
        if len(a["locations"]) < 3:
            a["locations"].append(h["location"])
    ranked = sorted(agg.items(), key=lambda kv: (-len(kv[1]["locations"]), kv[0]))[:limit]
    return {host: {"schemes": sorted(v["schemes"]), "ports": sorted(v["ports"]), "locations": v["locations"]}
            for host, v in ranked}
