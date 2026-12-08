from __future__ import annotations

import re
from pathlib import Path

import pytest

from dpdpgate.catalog import load_catalog
from dpdpgate.policy import Action, Policy, RuleOverride, compile_policy

CATALOG = load_catalog()


def test_builtin_packs_load_and_reference_real_detectors() -> None:
    assert {"dpdp", "secrets"} <= set(CATALOG.packs)
    for pack in CATALOG.packs.values():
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
    c = compile_policy(pol, CATALOG)
    (aad,) = c.by_detector["in.aadhaar"]
    assert aad.action is Action.BLOCK and aad.min_confidence == 0.95
    assert "contact.email" not in c.by_detector


def test_unknown_pack_or_rule_rejected() -> None:
    with pytest.raises(ValueError, match="unknown packs"):
        compile_policy(Policy(packs=["nope"]), CATALOG)
    with pytest.raises(ValueError, match="not in selected packs"):
        compile_policy(Policy(packs=["secrets"], overrides={"dpdp.pan": RuleOverride()}), CATALOG)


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
