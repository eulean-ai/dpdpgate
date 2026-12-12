"""Control tests: prove each safety check CAN fail.

A green suite only means something if the assertions would go red when the protection is
missing. Each test here disables or breaks one protection and shows the check detects it.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

import pytest

from dpdpgate import audit as audit_mod
from dpdpgate import jsonio
from dpdpgate.detect.base import RegexDetector, context_words
from dpdpgate.fakes import Fakes
from dpdpgate.tokens import Vault
from tests.test_gateway import openai_body, openai_stream_text, pii_prompt, upstream_text


async def test_control_no_policy_leaks_raw_pii_upstream(
    harness_factory: Callable[..., Any], fakes: Fakes
) -> None:
    """With protection disabled, the 'raw PII never reaches upstream' assertion fails."""
    off = {
        r: {"enabled": False}
        for r in (
            "dpdp.aadhaar",
            "dpdp.pan",
            "dpdp.mobile",
            "dpdp.email",
            "dpdp.upi",
            "dpdp.payment_card",
            "dpdp.passport",
            "dpdp.voter_id",
            "dpdp.vehicle_reg",
            "dpdp.abha_number",
            "dpdp.abha_address",
            "dpdp.bank_account",
            "dpdp.gstin",
            "dpdp.ifsc",
        )
    }
    async for h in harness_factory({"open": {"packs": ["dpdp"], "overrides": off}}):
        text, vals = pii_prompt(fakes)
        await h.client.post(
            "/v1/chat/completions", json=openai_body(text), headers=h.headers("open")
        )
        sent = upstream_text(h)
        assert all(v in sent for v in vals.values())


async def test_control_no_secrets_pack_means_no_block(harness_factory: Callable[..., Any]) -> None:
    async for h in harness_factory({"nosec": {"packs": ["dpdp"]}}):
        r = await h.client.post(
            "/v1/chat/completions",
            json=openai_body("sk-proj-" + "Ab1" * 12),
            headers=h.headers("nosec"),
        )
        assert r.status_code == 200


def test_control_checksum_is_what_rejects_bad_aadhaar(fakes: Fakes) -> None:
    from dpdpgate.detect import get_detector

    real = get_detector("in.aadhaar")
    assert isinstance(real, RegexDetector)
    no_checksum = RegexDetector("x", "X", real.pattern, lambda m: 0.9, context_words("aadhaar"))
    bad = fakes.aadhaar_bad_checksum()
    assert real.detect(bad) == []
    assert len(no_checksum.detect(bad)) == 1


def test_control_naive_stream_restore_breaks_on_split() -> None:
    """Restoring each chunk independently (no hold-back) fails the split-point test."""
    v = Vault()
    tok = v.token("PAN", "ABCPE1234F")
    text = f"PAN {tok} ok"
    expected = v.restore(text)
    naive = [v.restore(text[:i]) + v.restore(text[i:]) for i in range(len(text) + 1)]
    assert any(n != expected for n in naive)


async def test_control_stream_check_detects_missing_restore(
    h: Any, fakes: Fakes, monkeypatch: pytest.MonkeyPatch
) -> None:
    from dpdpgate.tokens import StreamRestorer

    monkeypatch.setattr(StreamRestorer, "feed", lambda self, c: c)
    monkeypatch.setattr(StreamRestorer, "flush", lambda self: "")
    a = fakes.aadhaar()
    r = await h.client.post(
        "/v1/chat/completions", json=openai_body(f"aadhaar {a}", stream=True), headers=h.headers()
    )
    assert a not in openai_stream_text(r.text)


async def test_control_audit_check_detects_unmasked_values(
    h: Any, fakes: Fakes, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(audit_mod, "mask", lambda v: v)
    text, vals = pii_prompt(fakes)
    await h.client.post("/v1/chat/completions", json=openai_body(text), headers=h.headers())
    assert vals["aadhaar"] in h.sink.events[-1].model_dump_json()


def test_control_pack_reference_scanner_catches_hardcoding() -> None:
    pat = re.compile(r"""["'](dpdp|gdpr|hipaa)["'.]""", re.IGNORECASE)
    assert pat.search('if pack.id == "dpdp":')
    assert pat.search("rule = 'dpdp.aadhaar'")


def test_control_json_escape_needed_for_tool_args() -> None:
    v = Vault()
    v.token("NAME", 'Ravi "R" Kumar')
    with pytest.raises(jsonio.JSONDecodeError):
        jsonio.loads(v.restore('{"who": "[NAME_1]"}'))
