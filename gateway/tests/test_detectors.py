"""Every detector: positive, negative, and checksum/validation-fail cases. Synthetic data only."""

from __future__ import annotations

import pytest

from dpdpgate.detect import get_detector, resolve_overlaps
from dpdpgate.detect.validators import (
    gstin_check_char,
    gstin_valid,
    luhn_valid,
    verhoeff_check_digit,
    verhoeff_valid,
)
from dpdpgate.fakes import Fakes


def hits(det_id: str, text: str, min_conf: float = 0.0) -> list[str]:
    return [s.value for s in get_detector(det_id).detect(text) if s.confidence >= min_conf]


def conf(det_id: str, text: str) -> float:
    spans = get_detector(det_id).detect(text)
    assert len(spans) == 1, spans
    return spans[0].confidence


# ---------------------------------------------------------------- validators


def test_verhoeff_reference_vector() -> None:
    assert verhoeff_check_digit("236") == "3"
    assert verhoeff_valid("2363")
    assert not verhoeff_valid("2364")


def test_verhoeff_catches_every_single_digit_error(fakes: Fakes) -> None:
    good = fakes.aadhaar(sep="")
    for i in range(12):
        for d in "0123456789":
            if d != good[i]:
                assert not verhoeff_valid(good[:i] + d + good[i + 1 :])


def test_luhn() -> None:
    assert luhn_valid("4111111111111111")
    assert not luhn_valid("4111111111111112")


def test_gstin_checksum(fakes: Fakes) -> None:
    g = fakes.gstin()
    assert gstin_valid(g)
    assert gstin_check_char(g[:14]) == g[14]
    wrong = "0" if g[14] != "0" else "1"
    assert not gstin_valid(g[:14] + wrong)


# ---------------------------------------------------------------- Aadhaar


@pytest.mark.parametrize("sep", [" ", "-", ""])
def test_aadhaar_positive(fakes: Fakes, sep: str) -> None:
    a = fakes.aadhaar(sep=sep)
    assert hits("in.aadhaar", f"Customer id {a} on file") == [a]


def test_aadhaar_context_boost(fakes: Fakes) -> None:
    a = fakes.aadhaar()
    assert conf("in.aadhaar", f"my number is {a}") == 0.9
    assert conf("in.aadhaar", f"my aadhaar is {a}") == 0.99


def test_aadhaar_checksum_fail(fakes: Fakes) -> None:
    for _ in range(50):
        assert hits("in.aadhaar", f"aadhaar {fakes.aadhaar_bad_checksum()}") == []


def test_aadhaar_negatives(fakes: Fakes) -> None:
    a = fakes.aadhaar(sep="")
    assert hits("in.aadhaar", "1" + a[1:]) == []  # cannot start with 0/1
    assert hits("in.aadhaar", "9" + a) == []  # part of longer number
    assert hits("in.aadhaar", a + "7") == []
    assert hits("in.aadhaar", f"{a[:4]} {a[4:8]}-{a[8:]}") == []  # inconsistent separators
    assert hits("in.aadhaar", "order 1234 5678") == []


# ---------------------------------------------------------------- PAN


def test_pan_positive(fakes: Fakes) -> None:
    p = fakes.pan()
    assert hits("in.pan", f"PAN: {p}.") == [p]
    assert conf("in.pan", f"PAN: {p}") == 0.98
    assert conf("in.pan", f"ref {p}") == 0.9


def test_pan_invalid_holder_type_fails(fakes: Fakes) -> None:
    p = fakes.pan()
    assert hits("in.pan", p[:3] + "X" + p[4:]) == []  # 4th char must be a valid holder type


def test_pan_negatives(fakes: Fakes) -> None:
    p = fakes.pan()
    assert hits("in.pan", "X" + p) == []
    assert hits("in.pan", p.lower()) == []
    assert hits("in.pan", "ABCPE12345") == []


# ---------------------------------------------------------------- GSTIN


def test_gstin_positive(fakes: Fakes) -> None:
    g = fakes.gstin()
    assert hits("in.gstin", f"GSTIN {g}") == [g]
    assert hits("in.pan", f"GSTIN {g}") == []  # embedded PAN is not double-reported


def test_gstin_checksum_fail(fakes: Fakes) -> None:
    g = fakes.gstin()
    bad = g[:14] + ("0" if g[14] != "0" else "1")
    assert hits("in.gstin", bad) == []


def test_gstin_bad_state_code(fakes: Fakes) -> None:
    g = fakes.gstin()
    first14 = "45" + g[2:14]
    assert hits("in.gstin", first14 + gstin_check_char(first14)) == []


# ---------------------------------------------------------------- IFSC


def test_ifsc(fakes: Fakes) -> None:
    i = fakes.ifsc()
    assert hits("in.ifsc", f"IFSC {i}") == [i]
    assert conf("in.ifsc", f"IFSC {i}") == 0.95
    assert hits("in.ifsc", i[:4] + "1" + i[5:]) == []  # 5th char must be 0
    assert hits("in.ifsc", i + "X") == []


# ---------------------------------------------------------------- UPI / email


def test_upi_positive() -> None:
    assert hits("in.upi", "pay ravi123@okaxis now") == ["ravi123@okaxis"]
    assert hits("in.upi", "pay ravi123@okaxis.") == ["ravi123@okaxis"]
    assert conf("in.upi", "send to 9876543210@ybl") == 0.95


def test_upi_unknown_handle_needs_context() -> None:
    assert conf("in.upi", "ping me at someone@foo") == 0.5
    assert conf("in.upi", "my UPI is someone@foo") == 0.9


def test_upi_does_not_match_email() -> None:
    assert hits("in.upi", "mail user1234@example.com") == []


def test_email() -> None:
    assert hits("contact.email", "write to user.1234+x@mail.example.co.in today") == [
        "user.1234+x@mail.example.co.in"
    ]
    assert hits("contact.email", "ravi@okaxis") == []
    assert hits("contact.email", "not an @ email") == []


# ---------------------------------------------------------------- mobile


@pytest.mark.parametrize(
    "fmt", ["{m}", "+91 {m}", "+91-{m}", "+91{m}", "0{m}", "{a} {b}", "91 {m}"]
)
def test_mobile_positive(fakes: Fakes, fmt: str) -> None:
    m = fakes.mobile()
    text = fmt.format(m=m, a=m[:5], b=m[5:])
    assert hits("in.mobile", f"reach me on {text} please") == [text]


def test_mobile_negatives(fakes: Fakes) -> None:
    m = fakes.mobile()
    assert hits("in.mobile", "5" + m[1:]) == []  # must start 6-9
    assert hits("in.mobile", m + "1") == []  # 11 digits
    assert hits("in.mobile", "1" + m) == []
    assert hits("in.mobile", m[:9]) == []


# ---------------------------------------------------------------- payment card


def test_card_positive(fakes: Fakes) -> None:
    c = fakes.card()
    spaced = " ".join(c[i : i + 4] for i in range(0, 16, 4))
    assert hits("fin.payment_card", f"card {spaced}") == [spaced]
    assert hits("fin.payment_card", c) == [c]


def test_card_luhn_fail(fakes: Fakes) -> None:
    c = fakes.card()
    bad = c[:-1] + str((int(c[-1]) + 1) % 10)
    assert hits("fin.payment_card", bad) == []


def test_card_unknown_iin_lower_confidence(fakes: Fakes) -> None:
    c = fakes.card(prefix="9")
    assert conf("fin.payment_card", c) == 0.7


# ---------------------------------------------------------------- bank account


def test_bank_account_requires_context(fakes: Fakes) -> None:
    acct = fakes.bank_account()
    assert hits("in.bank_account", f"A/c no {acct}") == [acct]
    assert hits("in.bank_account", f"account number: {acct}") == [acct]
    assert hits("in.bank_account", f"order id {acct}") == []
    assert hits("in.bank_account", "account 12345678") == []  # too short


# ---------------------------------------------------------------- vehicle


def test_vehicle(fakes: Fakes) -> None:
    v = fakes.vehicle()
    assert hits("in.vehicle_reg", f"car {v} parked") == [v]
    assert hits("in.vehicle_reg", "MH12AB1234") == ["MH12AB1234"]
    assert hits("in.vehicle_reg", "22 BH 1234 AA") == ["22 BH 1234 AA"]


def test_vehicle_invalid_state() -> None:
    assert hits("in.vehicle_reg", "ZZ 12 AB 1234") == []
    assert hits("in.vehicle_reg", "MH 12 AB 12") == []


# ---------------------------------------------------------------- passport / voter id


def test_passport(fakes: Fakes) -> None:
    p = fakes.passport()
    assert conf("in.passport", f"passport {p}") == 0.92
    assert conf("in.passport", f"code {p}") == 0.5  # below default pack threshold
    assert hits("in.passport", "Q1234567") == []  # Q not issued
    assert hits("in.passport", "A0234567") == []


def test_voter_id(fakes: Fakes) -> None:
    v = fakes.voter_id()
    assert conf("in.voter_id", f"Voter ID {v}") == 0.92
    assert conf("in.voter_id", f"ref {v}") == 0.55
    assert hits("in.voter_id", v[:3] + "123456") == []


# ---------------------------------------------------------------- secrets


@pytest.mark.parametrize(
    "secret",
    [
        "sk-proj-" + "Ab1" * 12,
        "sk-ant-api03-" + "Zx9_" * 10,
        "AKIA" + "ABCDEFGHIJKLMNOP",
        "ghp_" + "a1B2" * 9,
        "rzp_live_" + "Ab12Cd34Ef56Gh",
        "AIza" + "B" * 20 + "c1d2e3f4g5h6i7j",
    ],
)
def test_secret_known_prefixes(secret: str) -> None:
    out = get_detector("secret.api_key").detect(f"use {secret} for auth")
    assert [s.value for s in out if s.confidence >= 0.99] == [secret]


def test_secret_entropy_with_context() -> None:
    tok = "Qm9vZ3Vz7Hk2LpXr4TzW8nYc"
    assert conf("secret.api_key", f"api key = {tok}") == 0.85
    assert hits("secret.api_key", f"value {tok}", min_conf=0.8) == []


def test_secret_negatives() -> None:
    assert hits("secret.api_key", "the quick brown fox jumps over the lazy dog") == []
    assert hits("secret.api_key", "token aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == []  # low entropy
    assert hits("secret.api_key", "sk-short") == []


def test_password() -> None:
    assert hits("secret.password", "my password is hunter2xyz ok") == ["hunter2xyz"]
    assert hits("secret.password", "password: 'S3cret!!'") == ["S3cret!!"]
    assert hits("secret.password", "reset your password soon") == []


# ---------------------------------------------------------------- cross-detector


def test_overlap_resolution_prefers_confident(fakes: Fakes) -> None:
    a = fakes.aadhaar()
    text = f"aadhaar {a}"
    spans = [
        s
        for d in ("in.aadhaar", "in.mobile", "in.bank_account")
        for s in get_detector(d).detect(text)
    ]
    kept = resolve_overlaps(spans)
    assert [s.detector for s in kept] == ["in.aadhaar"]


def test_clean_prose_has_no_findings() -> None:
    text = (
        "Please summarise the quarterly report. Revenue grew 12% to Rs 4,500 crore in FY2026, "
        "with 2,300 new branches across 18 states. Meeting at 10:30 on 12/03/2026, room 401."
    )
    from dpdpgate.detect import all_detectors

    found = {
        d: s for d, det in all_detectors().items() for s in det.detect(text) if s.confidence >= 0.7
    }
    assert found == {}


# ---------------------------------------------------------------- ABHA


def test_abha_number_grouped(fakes: Fakes) -> None:
    v = fakes.abha_number()
    assert hits("in.abha_number", f"patient {v} admitted", 0.8) == [v]
    s = fakes.abha_number(sep=" ")
    assert hits("in.abha_number", f"ref {s} ok", 0.8) == [s]


def test_abha_number_bare_needs_context(fakes: Fakes) -> None:
    bare = fakes.abha_number(sep="")
    assert hits("in.abha_number", f"order {bare} shipped", 0.8) == []
    assert hits("in.abha_number", f"ABHA no {bare}", 0.8) == [bare]
    assert hits("in.abha_number", f"health id: {bare}", 0.8) == [bare]


def test_abha_number_near_misses(fakes: Fakes) -> None:
    bare = fakes.abha_number(sep="")
    assert hits("in.abha_number", f"ABHA {bare}7") == []  # 15 digits
    assert hits("in.abha_number", f"ABHA {bare[:-1]}") == []  # 13 digits
    assert hits("in.abha_number", "ABHA 12-3456-7890 1234") == []  # mixed separators
    assert hits("in.abha_number", "ABHA 123-456-7890-1234") == []  # wrong grouping
    assert hits("in.abha_number", "ABHA 9" + bare) == []  # part of a longer number


def test_abha_number_does_not_yield_aadhaar_or_mobile(fakes: Fakes) -> None:
    v = fakes.abha_number()
    assert hits("in.aadhaar", f"ABHA {v}") == []
    assert hits("in.mobile", f"ABHA {v}") == []
    assert hits("in.mobile", "ABHA 91-7226-8461-5040") == []


def test_abha_address(fakes: Fakes) -> None:
    a = fakes.abha_address()
    assert hits("in.abha_address", f"my health address is {a}.") == [a]
    assert hits("in.abha_address", "use neha_44@NDHM for records") == ["neha_44@NDHM"]
    assert hits("in.abha_address", "sandbox test01@sbx") == ["test01@sbx"]


def test_abha_address_near_misses() -> None:
    assert hits("in.abha_address", "mail neha@abdm.gov.in") == []  # an email domain
    assert hits("in.abha_address", "neha@abdmx") == []
    assert hits("in.abha_address", "ab@abdm") == []  # too short
    assert hits("in.abha_address", "neha@okaxis") == []


def test_abha_address_is_not_upi(fakes: Fakes) -> None:
    a = fakes.abha_address()
    assert hits("in.upi", f"upi {a}") == []
    assert hits("in.upi", "upi neha556@okaxis") == ["neha556@okaxis"]
