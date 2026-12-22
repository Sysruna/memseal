"""CLI entrypoint for memseal."""

from __future__ import annotations

import argparse
import os

from .mcp_server import MemsealMCPServer
from .server import create_server
from .store import MemsealStore


def main() -> int:
    p = argparse.ArgumentParser(prog="memseal", description="Korean-native, pre-memory PII-gated, bi-temporal memory engine.")
    sub = p.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("serve")
    sp.add_argument("--host", default=os.environ.get("MEMSEAL_HOST", "127.0.0.1"))
    sp.add_argument("--port", type=int, default=int(os.environ.get("MEMSEAL_PORT", "8796")))
    sub.add_parser("mcp")
    args = p.parse_args()

    db_path = os.environ.get("MEMSEAL_DB_PATH", "/tmp/memseal.sqlite")
    store = MemsealStore(db_path=db_path)
    if args.cmd == "mcp":
        MemsealMCPServer(store).serve_stdio()
        return 0
    srv = create_server(store, host=args.host, port=args.port, api_token=os.environ.get("MEMSEAL_API_TOKEN") or None)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
