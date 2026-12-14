"""CLI entrypoint: python -m src.web [--host 0.0.0.0] [--port 8080]"""
import argparse
import os

import uvicorn


def main(argv: list[str] | None = None) -> int:
    default_port = int(os.environ.get("PORT") or os.environ.get("PQC_WEB_PORT") or "8080")
    parser = argparse.ArgumentParser(prog="python -m src.web", description="Run the PQC Security Suite Control Plane & API.")
    parser.add_argument("--host", default=os.environ.get("PQC_WEB_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=default_port)
    args = parser.parse_args(argv)
    uvicorn.run("src.web.app:app", host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
