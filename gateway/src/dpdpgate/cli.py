"""Operator CLI: issue gateway keys, encrypt provider keys, run the server."""

from __future__ import annotations

import argparse
import getpass
import sys

from cryptography.fernet import Fernet

from .config import hash_key, new_gateway_key
from .ext.cli import add_parser as add_ext_parser


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="dpdpgate")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("new-key", help="issue a gateway key; prints key (show once) and its sha256")
    sub.add_parser("new-master-key", help="generate a Fernet master key for DPDPGATE_MASTER_KEY")
    sub.add_parser(
        "encrypt-key",
        help="encrypt a provider key (read from stdin/prompt) with DPDPGATE_MASTER_KEY",
    )
    serve = sub.add_parser("serve", help="run the gateway")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    serve.add_argument("--workers", type=int, default=1)
    add_ext_parser(sub)
    a = p.parse_args(argv)

    if a.cmd == "ext":
        return int(a.fn(a))

    if a.cmd == "new-key":
        k = new_gateway_key()
        print(f"key:        {k}\nkey_sha256: {hash_key(k)}")
    elif a.cmd == "new-master-key":
        print(Fernet.generate_key().decode())
    elif a.cmd == "encrypt-key":
        import os

        mk = os.environ.get("DPDPGATE_MASTER_KEY")
        if not mk:
            print("DPDPGATE_MASTER_KEY not set", file=sys.stderr)
            return 2
        secret = (
            sys.stdin.readline().strip()
            if not sys.stdin.isatty()
            else getpass.getpass("provider key: ")
        )
        print(Fernet(mk.encode()).encrypt(secret.encode()).decode())
    elif a.cmd == "serve":
        import uvicorn

        uvicorn.run(
            "dpdpgate.app:main_app",
            factory=True,
            host=a.host,
            port=a.port,
            workers=a.workers,
            loop="uvloop",
            http="httptools",
            access_log=False,
            server_header=False,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
