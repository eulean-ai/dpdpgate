"""stdlib JSON wrapper: the edge cases where it differs from orjson must stay closed."""

from __future__ import annotations

import pytest

from dpdpgate import jsonio


@pytest.mark.parametrize("raw", [b"NaN", b'{"a": Infinity}', b"[-Infinity]"])
def test_rejects_non_json_constants(raw: bytes) -> None:
    with pytest.raises(jsonio.JSONDecodeError):
        jsonio.loads(raw)


@pytest.mark.parametrize(
    "raw",
    [
        b"[" * 100_000 + b"]" * 100_000,  # too deep
        b"1" * 10_000,  # integer past the int/str digit limit
        b"\xff\xfe{}",  # not UTF-8
        b"{",
    ],
)
def test_one_error_type_for_bad_input(raw: bytes) -> None:
    with pytest.raises(jsonio.JSONDecodeError):
        jsonio.loads(raw)


def test_lone_surrogate_round_trips_as_valid_utf8() -> None:
    obj = jsonio.loads(b'{"t": "a\\ud800b"}')
    out = jsonio.dumps(obj)
    out.decode("utf-8")
    assert jsonio.loads(out) == obj


def test_compact_and_unicode_safe() -> None:
    obj = {"name": "आधार", "n": [1, 2.5, None, True]}
    out = jsonio.dumps(obj)
    assert b" " not in out
    assert jsonio.loads(out) == obj
    with pytest.raises(ValueError):
        jsonio.dumps({"x": float("nan")})
