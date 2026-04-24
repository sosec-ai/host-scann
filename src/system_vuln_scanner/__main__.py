"""Run the web UI: python -m system_vuln_scanner"""

from __future__ import annotations

import argparse

import uvicorn

from system_vuln_scanner.main import app


def main() -> None:
    parser = argparse.ArgumentParser(description="System vulnerability scanner web UI")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address")
    parser.add_argument("--port", type=int, default=8765, help="TCP port")
    args = parser.parse_args()
    uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
