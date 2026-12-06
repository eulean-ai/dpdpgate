from __future__ import annotations

import re
from pathlib import Path

import pytest

from dpdpgate.policy import Action, Policy, RuleOverride, compile_policy, load_builtin_packs

PACKS = load_builtin_packs()


def test_builtin_packs_load_and_reference_real_detectors() -> None:
    assert {"dpdp", "secrets"} <= set(PACKS)
    for pack in PACKS.values():
        assert pack.rules
        for r in pack.rules:
            assert r.reason


def test_overrides_change_action_threshold_and_disable() -> None:
    pol = Policy(
        packs=["dpdp"],
        overrides={
            "dpdp.aadhaar": RuleOverride(action=Action.BLOCK, min_confidence=0.95),
            "dpdp.email": RuleOverride(enabled=False),
        },
    )
    c = compile_policy(pol, PACKS)
    (aad,) = c.by_detector["in.aadhaar"]
    assert aad.action is Action.BLOCK and aad.min_confidence == 0.95
    assert "contact.email" not in c.by_detector


def test_unknown_pack_or_rule_rejected() -> None:
    with pytest.raises(ValueError, match="unknown packs"):
        compile_policy(Policy(packs=["nope"]), PACKS)
    with pytest.raises(ValueError, match="not in selected packs"):
        compile_policy(Policy(packs=["secrets"], overrides={"dpdp.pan": RuleOverride()}), PACKS)


def test_core_code_never_references_a_specific_pack() -> None:
    """Rule packs are data. Core code must not special-case DPDP (or any law)."""
    src = Path(__file__).parents[1] / "src" / "dpdpgate"
    pat = re.compile(r"""["'](dpdp|gdpr|hipaa)["'.]""", re.IGNORECASE)
    offenders = [
        f"{p.name}:{i}"
        for p in src.rglob("*.py")
        for i, line in enumerate(p.read_text().splitlines(), 1)
        if pat.search(line)
    ]
    assert offenders == []
