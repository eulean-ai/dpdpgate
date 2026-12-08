"""Rule packs and per-app policy.

Pack = data (YAML): which detector, which legal category, default action/threshold, why.
Policy = per app: which packs, plus per-rule overrides. compile_policy() turns both into
a lookup the inspector uses per request.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from importlib import resources
from pathlib import Path
from typing import Protocol

import yaml
from pydantic import BaseModel, ConfigDict, Field

from .detect import Detector, all_detectors


class Action(StrEnum):
    ALLOW = "allow"
    FLAG = "flag"
    TOKENISE = "tokenise"
    REDACT = "redact"
    BLOCK = "block"

    @property
    def severity(self) -> int:
        return _SEVERITY[self]


_SEVERITY = {
    Action.ALLOW: 0,
    Action.FLAG: 1,
    Action.TOKENISE: 2,
    Action.REDACT: 3,
    Action.BLOCK: 4,
}


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Rule(_Strict):
    id: str
    detector: str
    category: str
    action: Action
    min_confidence: float = Field(ge=0, le=1)
    reason: str
    reference: str = ""


class RulePack(_Strict):
    id: str
    name: str
    version: str
    description: str = ""
    rules: list[Rule]


class RuleOverride(_Strict):
    action: Action | None = None
    min_confidence: float | None = Field(default=None, ge=0, le=1)
    enabled: bool = True


class Policy(_Strict):
    packs: list[str]
    overrides: dict[str, RuleOverride] = Field(default_factory=dict)
    # Response inspection (v1): record personal data the model generated. Never blocks.
    inspect_response: bool = True


@dataclass(frozen=True, slots=True)
class EffectiveRule:
    rule_id: str
    pack_id: str
    detector: str
    label: str
    category: str
    action: Action
    min_confidence: float
    reason: str
    reference: str


@dataclass(frozen=True, slots=True)
class CompiledPolicy:
    by_detector: dict[str, tuple[EffectiveRule, ...]]
    detectors: dict[str, Detector]

    @property
    def detector_ids(self) -> tuple[str, ...]:
        return tuple(self.by_detector)


def load_pack_file(path: Path, known: Mapping[str, Detector] | None = None) -> RulePack:
    pack = RulePack.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    known = all_detectors() if known is None else known
    for r in pack.rules:
        if r.detector not in known:
            raise ValueError(f"pack {pack.id}: rule {r.id} uses unknown detector {r.detector}")
    return pack


def load_builtin_packs() -> dict[str, RulePack]:
    packs: dict[str, RulePack] = {}
    for f in sorted(Path(str(resources.files("dpdpgate") / "packs")).glob("*.yaml")):
        pack = load_pack_file(f)
        if pack.id in packs:
            raise ValueError(f"duplicate pack id {pack.id}")
        packs[pack.id] = pack
    return packs


class _Catalog(Protocol):
    @property
    def detectors(self) -> Mapping[str, Detector]: ...
    @property
    def packs(self) -> Mapping[str, RulePack]: ...


NAMES_PACK_HINT = (
    "pack 'names' needs the name model: run `dpdpgate models fetch --dir DIR` "
    "(install with the ner extra) and set DPDPGATE_NER_MODEL_DIR=DIR"
)


def compile_policy(policy: Policy, catalog: _Catalog) -> CompiledPolicy:
    packs = catalog.packs
    missing = [p for p in policy.packs if p not in packs]
    if missing:
        if "names" in missing:
            raise ValueError(NAMES_PACK_HINT)
        raise ValueError(f"unknown packs: {missing}")
    rule_ids = {r.id for p in policy.packs for r in packs[p].rules}
    unknown = set(policy.overrides) - rule_ids
    if unknown:
        raise ValueError(f"overrides for rules not in selected packs: {sorted(unknown)}")

    by_det: dict[str, list[EffectiveRule]] = {}
    for pid in policy.packs:
        for r in packs[pid].rules:
            ov = policy.overrides.get(r.id)
            if ov is not None and not ov.enabled:
                continue
            eff = EffectiveRule(
                rule_id=r.id,
                pack_id=pid,
                detector=r.detector,
                label=catalog.detectors[r.detector].label,
                category=r.category,
                action=ov.action if ov and ov.action else r.action,
                min_confidence=(
                    ov.min_confidence if ov and ov.min_confidence is not None else r.min_confidence
                ),
                reason=r.reason,
                reference=r.reference,
            )
            by_det.setdefault(r.detector, []).append(eff)
    return CompiledPolicy(
        {k: tuple(v) for k, v in by_det.items()},
        {k: catalog.detectors[k] for k in by_det},
    )
