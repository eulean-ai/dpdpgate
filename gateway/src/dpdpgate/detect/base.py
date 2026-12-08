"""Detector contract and registry.

A detector finds spans of one data type in plain text and says how confident it is.
Detectors know nothing about laws or policies: rule packs (YAML) map detectors to
legal categories and default actions.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Protocol


@dataclass(frozen=True, slots=True)
class Span:
    start: int
    end: int
    detector: str
    confidence: float
    # Raw matched text. Lives only in memory for the duration of a request; never logged.
    value: str = field(repr=False)


class DetectionRefused(Exception):
    """A detector cannot inspect this text within its limits. The request is refused, never
    passed through unchecked."""


class Detector(Protocol):
    id: str
    label: str  # placeholder label, e.g. AADHAAR -> [AADHAAR_1]

    def detect(self, text: str) -> list[Span]: ...


_REGISTRY: dict[str, Detector] = {}


def register(det: Detector) -> Detector:
    if det.id in _REGISTRY:
        raise ValueError(f"duplicate detector id {det.id}")
    _REGISTRY[det.id] = det
    return det


def get_detector(det_id: str) -> Detector:
    return _REGISTRY[det_id]


def all_detectors() -> dict[str, Detector]:
    return dict(_REGISTRY)


def has_context(
    text: str, start: int, end: int, words: re.Pattern[str] | None, window: int
) -> bool:
    if words is None:
        return False
    lo = max(0, start - window)
    hi = min(len(text), end + window)
    return words.search(text, lo, hi) is not None


def context_words(*words: str) -> re.Pattern[str]:
    alts = "|".join(re.escape(w) for w in words)
    return re.compile(rf"(?<![A-Za-z])(?:{alts})(?![A-Za-z])", re.IGNORECASE)


@dataclass
class RegexDetector:
    """Regex candidate -> optional validator -> confidence (boosted by nearby context words).

    validate(match_text) returns None to reject the candidate, or a base confidence.
    """

    id: str
    label: str
    pattern: re.Pattern[str]
    validate: Callable[[re.Match[str]], float | None]
    context: re.Pattern[str] | None = None
    context_confidence: float | None = None
    context_window: int = 40
    require_context: bool = False

    def detect(self, text: str) -> list[Span]:
        out: list[Span] = []
        for m in self.pattern.finditer(text):
            conf = self.validate(m)
            if conf is None:
                continue
            ctx = has_context(text, m.start(), m.end(), self.context, self.context_window)
            if self.require_context and not ctx:
                continue
            if ctx and self.context_confidence is not None:
                conf = max(conf, self.context_confidence)
            out.append(Span(m.start(), m.end(), self.id, conf, m.group(0)))
        return out


def resolve_overlaps(spans: Iterable[Span]) -> list[Span]:
    """Keep the most confident (then longest) span where spans overlap. Returns spans by start."""
    ranked = sorted(spans, key=lambda s: (-s.confidence, -(s.end - s.start), s.start))
    kept: list[Span] = []
    for s in ranked:
        if all(s.end <= k.start or s.start >= k.end for k in kept):
            kept.append(s)
    kept.sort(key=lambda s: s.start)
    return kept
