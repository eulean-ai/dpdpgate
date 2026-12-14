"""Operator CLI: issue gateway keys, encrypt provider keys, run the server."""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from cryptography.fernet import Fernet

from .config import hash_key, new_gateway_key
from .ext.cli import add_parser as add_ext_parser
from .scanlogs import add_parser as add_scanlogs_parser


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
    db = sub.add_parser("db", help="Postgres mode: manage the gw_* schema")
    dbs = db.add_subparsers(dest="db_cmd", required=True)
    dbs.add_parser("migrate", help="apply pending migrations (uses DPDPGATE_DATABASE_URL)")
    add_ext_parser(sub)
    add_scanlogs_parser(sub)
    models = sub.add_parser("models", help="fetch or verify the pinned ML model (name detection)")
    ms = models.add_subparsers(dest="models_cmd", required=True)
    for name, helptext in (
        ("fetch", "download the pinned name model (sha256-checked) into --dir"),
        ("verify", "check the files in --dir against the pinned sha256"),
    ):
        m = ms.add_parser(name, help=helptext)
        m.add_argument("--dir", type=Path, required=True)
    a = p.parse_args(argv)

    if a.cmd == "models":
        from .ner.models import NAMES_MODEL, ModelError, fetch, verify

        try:
            (fetch if a.models_cmd == "fetch" else verify)(NAMES_MODEL, a.dir)
        except (ModelError, OSError) as e:
            print(e, file=sys.stderr)
            return 1
        print(
            f"ok {NAMES_MODEL.name} ({NAMES_MODEL.license}) in {a.dir}. "
            f"Set DPDPGATE_NER_MODEL_DIR={a.dir} and add pack 'names' to a policy."
        )
        return 0

    if a.cmd == "db":
        return _db(a.db_cmd)

    if a.cmd in ("ext", "scan", "scan-logs"):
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


def _db(cmd: str) -> int:
    import os

    from .store import MISSING_DRIVER

    url = os.environ.get("DPDPGATE_DATABASE_URL", "").strip()
    if not url:
        print("DPDPGATE_DATABASE_URL not set", file=sys.stderr)
        return 2
    try:
        from .store.migrate import migrate
    except ImportError:
        print(MISSING_DRIVER, file=sys.stderr)
        return 2
    import psycopg

    assert cmd == "migrate"
    try:
        applied = migrate(url)
    except psycopg.OperationalError as e:
        # libpq connection errors name host, port and user, never the password.
        print(f"migrate failed: {str(e).strip().splitlines()[0]}", file=sys.stderr)
        return 1
    except psycopg.Error as e:
        print(f"migrate failed: {type(e).__name__} (sqlstate {e.sqlstate})", file=sys.stderr)
        return 1
    if applied:
        print("applied migrations: " + ", ".join(f"{v:04d}" for v in applied))
    else:
        print("database schema is up to date")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
