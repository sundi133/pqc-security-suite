"""CLI: python -m src.cbom <repo_path> [--out cbom.json] [--ledger coverage-ledger.json]

Scans a repository (Python AST, Java/Kotlin, Go, JS/TS, C#, Rust, C/C++, TLS configs, IaC,
certificates) and prints a CycloneDX 1.7 CBOM with HNDL risk scores.
"""
import argparse
import json
import sys

from src.cbom.repo_scanner import scan_repository
from src.cbom.risk_and_bom import build_cyclonedx_1_7_cbom


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m src.cbom", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("repo_path", help="Directory to scan recursively")
    parser.add_argument("--out", help="Write the CBOM to this file instead of stdout")
    parser.add_argument("--ledger", help="Also write the coverage ledger (what was / wasn't scanned)")
    args = parser.parse_args(argv)

    findings, ledger = scan_repository(args.repo_path)
    cbom = build_cyclonedx_1_7_cbom(findings)
    text = json.dumps(cbom, indent=2)
    if args.ledger:
        with open(args.ledger, "w", encoding="utf-8") as fh:
            json.dump(ledger, fh, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(f"Wrote {len(cbom['components'])} components to {args.out} "
              f"({ledger['files_scanned']}/{ledger['files_seen']} files scanned)", file=sys.stderr)
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
