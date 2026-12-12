"""JSON in and out of the gateway, on the standard library only.

orjson was dropped in December 2026: its releases up to 3.13.0 have unfixed advisories
(GHSA-8w9h-qcf8-jg86 key-cache poisoning across requests, GHSA-gxwc-9pfr-x84p and
GHSA-x24x-6cph-g679 heap overflows in dumps, GHSA-xx49-6mph-j9xm use-after-free in loads).
For a gateway holding many tenants' personal data in one process, cross-request leaks are the
worst failure, so we take the slower parser.

Rules kept from before: NaN/Infinity are rejected, output is compact, and any parse failure
(bad syntax, too deep, huge integers) is one exception type.
"""

from __future__ import annotations

import json
from typing import Any


class JSONDecodeError(ValueError):
    """Input is not acceptable JSON."""


def _no_constants(name: str) -> Any:
    raise JSONDecodeError(f"{name} is not valid JSON")


def loads(data: bytes | bytearray | str) -> Any:
    try:
        return json.loads(data, parse_constant=_no_constants)
    except (ValueError, RecursionError, UnicodeDecodeError) as e:
        raise JSONDecodeError("invalid JSON") from e


def dumps_str(obj: Any) -> str:
    # ensure_ascii keeps output valid UTF-8 even if a string holds a lone surrogate.
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def dumps(obj: Any) -> bytes:
    return dumps_str(obj).encode("ascii")
