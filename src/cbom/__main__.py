"""CLI: python -m src.cbom <repo_path> [--out cbom.json] [--sarif out.sarif] [--baseline old.json --fail-on P1-HIGH]

Scans a repository (Python AST, Java/Kotlin, Go, JS/TS, C#, Rust, C/C++, TLS/SSH configs, IaC,
certificates, toolchains and base images) and emits a CycloneDX 1.7 CBOM with HNDL risk, Mosca
timeline and NIST IR 8547 / CNSA 2.0 deadlines per asset.

CI usage: --sarif for GitHub code scanning, --baseline to report only what a change introduced,
--fail-on to break the build on new findings at or above a priority.
Exit codes: 0 ok, 1 gate failed, 2 usage error.
"""
import argparse
import json
import sys

from src.cbom.repo_scanner import scan_repository
from src.cbom.risk_and_bom import build_cyclonedx_1_7_cbom
from src.cbom.sarif import PRIORITY_ORDER, cbom_to_sarif, compare_to_baseline, gate


def _p(c: dict, key: str) -> str:
    return next((p["value"] for p in c.get("properties", []) if p["name"] == key), "")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m src.cbom", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("repo_path", help="Directory to scan recursively")
    parser.add_argument("--out", help="Write the CBOM to this file instead of stdout")
    parser.add_argument("--ledger", help="Also write the coverage ledger (what was / wasn't scanned, outbound hosts)")
    parser.add_argument("--sarif", help="Also write SARIF 2.1.0 (GitHub code scanning)")
    parser.add_argument("--baseline", help="Previous CBOM: only findings not in it count as new")
    parser.add_argument("--policy", help="Optional .pqc.yaml policy/suppression file (auto-detected at repo root)")
    parser.add_argument("--fail-on", default="none", choices=["none", *PRIORITY_ORDER],
                        help="Exit 1 if (new) vulnerable findings at or above this priority exist")
    args = parser.parse_args(argv)

    findings, ledger = scan_repository(args.repo_path, policy_file=args.policy)
    cbom = build_cyclonedx_1_7_cbom(findings)
    text = json.dumps(cbom, indent=2)
    if args.ledger:
        with open(args.ledger, "w", encoding="utf-8") as fh:
            json.dump(ledger, fh, indent=2)
    if args.sarif:
        with open(args.sarif, "w", encoding="utf-8") as fh:
            json.dump(cbom_to_sarif(cbom), fh, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(f"Wrote {len(cbom['components'])} components to {args.out} "
              f"({ledger['files_scanned']}/{ledger['files_seen']} files scanned)", file=sys.stderr)
    elif not args.sarif:
        print(text)

    vulnerable = [c for c in cbom["components"]
                  if c["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0]
    considered = vulnerable
    if args.baseline:
        with open(args.baseline, encoding="utf-8") as fh:
            diff = compare_to_baseline(cbom, json.load(fh))
        considered = diff["new"]
        print(f"baseline: {len(diff['new'])} new, {len(diff['fixed'])} fixed, {len(diff['unchanged'])} unchanged "
              "vulnerable findings", file=sys.stderr)
    failing = gate(considered, args.fail_on)
    for c in failing:
        print(f"::error file={_p(c, 'pqc:location').rsplit(':', 1)[0]}::{_p(c, 'pqc:hndl-priority')} "
              f"{c['name']} at {_p(c, 'pqc:location')}: {_p(c, 'pqc:remediation')}", file=sys.stderr)
    if failing:
        print(f"PQC gate failed: {len(failing)} {'new ' if args.baseline else ''}finding(s) at or above "
              f"{args.fail_on}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
