"""Deterministic detectors for Indian identifiers. Validation is real (checksums, code lists)."""

from __future__ import annotations

import re

from .base import RegexDetector, context_words, register
from .validators import gstin_valid, verhoeff_valid

# Digit-run guards: a candidate must not continue a longer digit sequence (with or without
# a single space/hyphen separator), so we never carve an ID out of a longer number.
_NO_DIGIT_BEFORE = r"(?<!\d)(?<!\d[ -])"
_NO_DIGIT_AFTER = r"(?![ -]?\d)"
_NO_ALNUM_BEFORE = r"(?<![A-Za-z0-9])"
_NO_ALNUM_AFTER = r"(?![A-Za-z0-9])"

# PAN 4th character = holder type (P person, C company, H HUF, F firm, A AOP, T trust,
# B BOI, L local authority, J artificial juridical person, G government).
_PAN_BODY = r"[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]"

# GST state codes (01-38) plus 97 (other territory) and 99 (centre jurisdiction).
_GST_STATES = {f"{i:02d}" for i in range(1, 39)} | {"97", "99"}

# RTO state/UT codes.
_RTO_STATES = frozenset(
    [
        "AN",
        "AP",
        "AR",
        "AS",
        "BR",
        "CG",
        "CH",
        "DD",
        "DL",
        "DN",
        "GA",
        "GJ",
        "HP",
        "HR",
        "JH",
        "JK",
        "KA",
        "KL",
        "LA",
        "LD",
        "MH",
        "ML",
        "MN",
        "MP",
        "MZ",
        "NL",
        "OD",
        "OR",
        "PB",
        "PY",
        "RJ",
        "SK",
        "TN",
        "TR",
        "TS",
        "TG",
        "UK",
        "UA",
        "UP",
        "WB",
    ]
)

# Known UPI PSP handles (non-exhaustive; unknown handles still match with context).
_UPI_HANDLES = frozenset(
    [
        "okaxis",
        "oksbi",
        "okhdfcbank",
        "okicici",
        "ybl",
        "ibl",
        "axl",
        "paytm",
        "pthdfc",
        "ptsbi",
        "ptyes",
        "ptaxis",
        "upi",
        "apl",
        "yapl",
        "rapl",
        "abfspay",
        "axisbank",
        "icici",
        "hdfcbank",
        "sbi",
        "kotak",
        "indus",
        "federal",
        "barodampay",
        "aubank",
        "idfcbank",
        "idbi",
        "pnb",
        "boi",
        "cnrb",
        "ubi",
        "unionbank",
        "jupiteraxis",
        "fam",
        "freecharge",
        "airtel",
        "slc",
        "superyes",
        "naviaxis",
        "waicici",
        "wahdfcbank",
        "waaxis",
        "wasbi",
        "timecosmos",
        "dbs",
        "rbl",
        "yesbank",
    ]
)


# ABHA address domains: @abdm (current), @ndhm (legacy), @sbx (ABDM sandbox).
_ABHA_HANDLES = frozenset(["abdm", "ndhm", "sbx"])


def _aadhaar(m: re.Match[str]) -> float | None:
    digits = re.sub(r"[ -]", "", m.group(0))
    return 0.9 if verhoeff_valid(digits) else None


register(
    RegexDetector(
        id="in.aadhaar",
        label="AADHAAR",
        # 12 digits, first digit 2-9, optionally grouped 4-4-4 with a consistent separator.
        pattern=re.compile(_NO_DIGIT_BEFORE + r"[2-9]\d{3}([ -]?)\d{4}\1\d{4}" + _NO_DIGIT_AFTER),
        validate=_aadhaar,
        context=context_words("aadhaar", "aadhar", "adhaar", "uid", "uidai", "आधार"),
        context_confidence=0.99,
    )
)

register(
    RegexDetector(
        id="in.pan",
        label="PAN",
        pattern=re.compile(_NO_ALNUM_BEFORE + _PAN_BODY + _NO_ALNUM_AFTER),
        validate=lambda m: 0.9,
        context=context_words("pan", "permanent account number", "income tax"),
        context_confidence=0.98,
    )
)


def _gstin(m: re.Match[str]) -> float | None:
    g = m.group(0)
    if g[:2] not in _GST_STATES or not gstin_valid(g):
        return None
    return 0.97


register(
    RegexDetector(
        id="in.gstin",
        label="GSTIN",
        pattern=re.compile(
            _NO_ALNUM_BEFORE + r"\d{2}" + _PAN_BODY + r"[1-9A-Z]Z[0-9A-Z]" + _NO_ALNUM_AFTER
        ),
        validate=_gstin,
    )
)

register(
    RegexDetector(
        id="in.ifsc",
        label="IFSC",
        # 4-letter bank code, literal 0, 6-char branch code.
        pattern=re.compile(_NO_ALNUM_BEFORE + r"[A-Z]{4}0[A-Z0-9]{6}" + _NO_ALNUM_AFTER),
        validate=lambda m: 0.8,
        context=context_words("ifsc", "branch", "neft", "rtgs", "imps"),
        context_confidence=0.95,
    )
)


def _upi(m: re.Match[str]) -> float | None:
    handle = m.group(2).lower()
    if handle in _ABHA_HANDLES:  # an ABHA address, not a payment address
        return None
    return 0.95 if handle in _UPI_HANDLES else 0.5


register(
    RegexDetector(
        id="in.upi",
        label="UPI",
        # user@handle where handle has no dot (that is what separates a VPA from an email).
        pattern=re.compile(
            r"(?<![\w.+\-@])([A-Za-z0-9][A-Za-z0-9._\-]{1,255})@([A-Za-z][A-Za-z0-9]{1,63})(?![\w@\-]|\.\w)"
        ),
        validate=_upi,
        context=context_words("upi", "vpa", "gpay", "phonepe", "paytm", "bhim"),
        context_confidence=0.9,
    )
)


def _mobile(m: re.Match[str]) -> float | None:
    return 0.85 if m.group(1) else 0.75


register(
    RegexDetector(
        id="in.mobile",
        label="PHONE",
        # Optional +91 / 91 / 0 prefix, then 10 digits starting 6-9, optionally split 5-5.
        pattern=re.compile(
            r"(?<![\d+])(?<!\d[ -])(\+91[ -]?|91[ -]|0)?[6-9]\d{4}[ -]?\d{5}" + _NO_DIGIT_AFTER
        ),
        validate=_mobile,
        context=context_words(
            "mobile", "phone", "ph", "mob", "call", "whatsapp", "contact", "cell", "tel", "otp"
        ),
        context_confidence=0.95,
    )
)

register(
    RegexDetector(
        id="in.bank_account",
        label="BANK_ACCOUNT",
        # Indian account numbers are 9-18 digits; meaningless without context, so it is required.
        pattern=re.compile(r"(?<![\d])\d{9,18}(?![\d])"),
        validate=lambda m: 0.85,
        context=context_words(
            "account",
            "a/c",
            "acct",
            "acc no",
            "acc. no",
            "account number",
            "bank",
            "savings",
            "current account",
        ),
        context_window=30,
        require_context=True,
    )
)


def _vehicle(m: re.Match[str]) -> float | None:
    if m.group("bh"):
        return 0.85
    return 0.85 if m.group("state").upper() in _RTO_STATES else None


register(
    RegexDetector(
        id="in.vehicle_reg",
        label="VEHICLE_REG",
        pattern=re.compile(
            _NO_ALNUM_BEFORE
            + r"(?:(?P<state>[A-Z]{2})[ -]?\d{1,2}[ -]?[A-Z]{1,3}[ -]?\d{4}"
            + r"|(?P<bh>\d{2}[ -]?BH[ -]?\d{4}[ -]?[A-Z]{1,2}))"
            + _NO_ALNUM_AFTER
        ),
        validate=_vehicle,
        context=context_words("vehicle", "registration", "car", "bike", "rc", "number plate"),
        context_confidence=0.95,
    )
)

register(
    RegexDetector(
        id="in.passport",
        label="PASSPORT",
        # Letter (not Q, X, Z) + 7 digits. Weak on its own; context raises confidence.
        pattern=re.compile(_NO_ALNUM_BEFORE + r"[A-PR-WY][1-9]\d{5}[1-9]" + _NO_ALNUM_AFTER),
        validate=lambda m: 0.5,
        context=context_words("passport", "passport no", "travel document"),
        context_confidence=0.92,
    )
)

register(
    RegexDetector(
        id="in.voter_id",
        label="VOTER_ID",
        # EPIC: 3 letters + 7 digits.
        pattern=re.compile(_NO_ALNUM_BEFORE + r"[A-Z]{3}\d{7}" + _NO_ALNUM_AFTER),
        validate=lambda m: 0.55,
        context=context_words("voter", "epic", "election", "electoral"),
        context_confidence=0.92,
    )
)


# ABHA number (Ayushman Bharat Health Account): 14 digits, usually shown 2-4-4-4. NHA publishes no
# check digit, so a bare 14-digit run is weak on its own; the grouping or nearby words make it.
def _abha_number(m: re.Match[str]) -> float | None:
    return 0.85 if m.group(1) else 0.5


register(
    RegexDetector(
        id="in.abha_number",
        label="ABHA",
        pattern=re.compile(
            _NO_DIGIT_BEFORE + r"\d{2}(?:([ -])\d{4}\1\d{4}\1\d{4}|\d{12})" + _NO_DIGIT_AFTER
        ),
        validate=_abha_number,
        context=context_words(
            "abha", "health id", "healthid", "health account", "abdm", "ndhm", "आभा"
        ),
        context_confidence=0.97,
    )
)

register(
    RegexDetector(
        id="in.abha_address",
        label="ABHA_ADDRESS",
        # name@abdm style health address; same shape as a UPI ID, told apart by the domain.
        pattern=re.compile(
            r"(?<![\w.+\-@])[A-Za-z0-9][A-Za-z0-9._]{2,31}@(?i:abdm|ndhm|sbx)(?![\w@\-]|\.\w)"
        ),
        validate=lambda m: 0.95,
    )
)
