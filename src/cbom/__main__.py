"""CLI: python -m src.cbom <repo_path> [--out cbom.json]

AST-scans a Python repository and prints a CycloneDX 1.7 CBOM with HNDL risk scores.
"""
import argparse
import json
import sys

from src.cbom.ast_scanner import scan_directory_ast
from src.cbom.risk_and_bom import build_cyclonedx_1_7_cbom


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m src.cbom", description=__doc__)
    parser.add_argument("repo_path", help="Directory to scan recursively for *.py files")
    parser.add_argument("--out", help="Write the CBOM to this file instead of stdout")
    args = parser.parse_args(argv)

    cbom = build_cyclonedx_1_7_cbom(scan_directory_ast(args.repo_path))
    text = json.dumps(cbom, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(f"Wrote {len(cbom['components'])} components to {args.out}", file=sys.stderr)
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
