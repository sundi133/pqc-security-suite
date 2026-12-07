"""Verify an audit pack: ML-DSA signature + every artifact hash.

    python -m src.agents.verify ./audit-pack-dir [--pubkey trusted-prover-key.hex]
    python -m src.agents.verify ./audit-pack.zip

Without --pubkey the key shipped inside the pack is used, which proves integrity but not
*who* produced it. Pin the prover's public key (from --signing-key <path>.pub) for identity.
"""
import argparse
import json
import sys
import tempfile
import zipfile
from pathlib import Path

from src.agents.artifacts import verify_audit_pack


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m src.agents.verify", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pack", help="Audit pack directory or audit-pack.zip")
    ap.add_argument("--pubkey", help="Trusted prover public key file (hex)")
    args = ap.parse_args(argv)
    pin = Path(args.pubkey).read_text() if args.pubkey else None
    with tempfile.TemporaryDirectory() as td:
        pack = Path(args.pack)
        if pack.suffix == ".zip":
            with zipfile.ZipFile(pack) as z:
                for name in z.namelist():
                    if Path(name).is_absolute() or ".." in Path(name).parts:
                        print(f"refusing unsafe path in zip: {name}", file=sys.stderr)
                        return 2
                z.extractall(td)
            pack = Path(td)
        res = verify_audit_pack(str(pack), pin)
    print(json.dumps(res, indent=2))
    return 0 if res["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
