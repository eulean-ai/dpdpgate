"""Checksum validators used by deterministic detectors. Pure functions, no I/O."""

from __future__ import annotations

from collections.abc import Callable

_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_VERHOEFF_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def verhoeff_valid(digits: str) -> bool:
    """True if the digit string (check digit last) passes Verhoeff."""
    if not digits.isdigit():
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_check_digit(digits: str) -> str:
    """Check digit to append to `digits` so the result is Verhoeff-valid."""
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(i + 1) % 8][int(ch)]]
    return str(_VERHOEFF_INV[c])


def luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or len(digits) < 2:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def luhn_check_digit(digits: str) -> str:
    for d in "0123456789":
        if luhn_valid(digits + d):
            return d
    raise ValueError("unreachable")


_B36 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def gstin_check_char(first14: str) -> str:
    """GSTIN check character (mod 36, alternating weights 1,2) over the first 14 chars."""
    total = 0
    for i, ch in enumerate(first14):
        v = _B36.index(ch) * (2 if i % 2 else 1)
        total += v // 36 + v % 36
    return _B36[(36 - total % 36) % 36]


def gstin_valid(gstin: str) -> bool:
    g = gstin.upper()
    if len(g) != 15 or any(ch not in _B36 for ch in g):
        return False
    return gstin_check_char(g[:14]) == g[14]


def mod97_valid(digits: str) -> bool:
    """ISO 7064 MOD 97-10 (as used by IBAN/LEI after letter->number mapping): value mod 97 == 1."""
    s = "".join(str(_B36.index(ch)) for ch in digits.upper()) if digits.isalnum() else ""
    return bool(s) and int(s) % 97 == 1


# Named validators for declarative (YAML) detectors. Input is the normalised match.
# Adding one here is a core change: extensions reference them by name only.
NAMED: dict[str, Callable[[str], bool]] = {
    "luhn": luhn_valid,
    "verhoeff": verhoeff_valid,
    "gstin": gstin_valid,
    "mod97": mod97_valid,
}


def with_check(algo: str, value: str) -> str | None:
    """Return `value` with its check digit(s) corrected for `algo` (value already normalised).

    Lets extension authors (and agents) produce valid fake examples. None if not applicable.
    """
    if algo == "luhn" and value.isdigit() and len(value) >= 2:
        return value[:-1] + luhn_check_digit(value[:-1])
    if algo == "verhoeff" and value.isdigit() and len(value) >= 2:
        return value[:-1] + verhoeff_check_digit(value[:-1])
    if algo == "gstin" and len(value) == 15 and all(c in _B36 for c in value.upper()):
        return value[:14] + gstin_check_char(value[:14].upper())
    if algo == "mod97" and value.isdigit() and len(value) >= 3:
        body = value[:-2]
        return body + f"{98 - int(body + '00') % 97:02d}"
    return None
