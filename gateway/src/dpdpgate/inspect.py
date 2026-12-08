"""Scan texts with the detectors a policy needs, decide per finding, transform."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field

from .detect import Span, resolve_overlaps
from .detect.base import DetectionRefused
from .policy import Action, CompiledPolicy, EffectiveRule
from .tokens import Vault

# Walks every inspectable text in a payload. The visitor gets (path, text) and returns the
# replacement text; the walker writes it back in place.
Visitor = Callable[[str, str], str]
Walker = Callable[[object, Visitor], None]


@dataclass(frozen=True, slots=True)
class Finding:
    rule: EffectiveRule
    path: str
    start: int
    end: int
    confidence: float
    value: str = field(repr=False)

    @property
    def action(self) -> Action:
        return self.rule.action


@dataclass(slots=True)
class Inspection:
    findings: list[Finding]
    vault: Vault
    detect_ms: float

    @property
    def action(self) -> Action:
        return max(
            (f.action for f in self.findings), key=lambda a: a.severity, default=Action.ALLOW
        )

    @property
    def blocking(self) -> list[Finding]:
        return [f for f in self.findings if f.action is Action.BLOCK]


def redaction_marker(label: str) -> str:
    return f"[REDACTED:{label}]"


class Inspector:
    def __init__(self, compiled: CompiledPolicy) -> None:
        self._compiled = compiled
        self._detectors = list(compiled.detectors.values())
        # True when a detector is CPU-heavy (ML): callers should run inspect() off the event loop
        self.offload = any(getattr(d, "offload", False) for d in self._detectors)

    def scan(self, text: str, path: str) -> list[Finding]:
        """Findings in text. A detector that refuses the text (DetectionRefused) fails the scan."""
        return self._scan(text, path, lenient=False)[0]

    def scan_lenient(self, text: str, path: str) -> tuple[list[Finding], list[str]]:
        """Like scan, but skips detectors that refuse the text and returns their ids.
        Only for audit-only scanning (model responses), never to decide what is sent."""
        return self._scan(text, path, lenient=True)

    def _scan(self, text: str, path: str, lenient: bool) -> tuple[list[Finding], list[str]]:
        skipped: list[str] = []
        if not text:
            return [], skipped
        candidates: list[tuple[Span, EffectiveRule]] = []
        for det in self._detectors:
            rules = self._compiled.by_detector[det.id]
            try:
                spans = det.detect(text)
            except DetectionRefused:
                if not lenient:
                    raise
                skipped.append(det.id)
                continue
            for span in spans:
                passing = [r for r in rules if span.confidence >= r.min_confidence]
                if passing:
                    candidates.append((span, max(passing, key=lambda r: r.action.severity)))
        rule_of = {id(s): r for s, r in candidates}
        kept = resolve_overlaps(s for s, _ in candidates)
        found = [Finding(rule_of[id(s)], path, s.start, s.end, s.confidence, s.value) for s in kept]
        return found, skipped

    def inspect(self, payload: object, walk: Walker) -> Inspection:
        """Scan all texts in payload. Does not modify it."""
        t0 = time.perf_counter()
        texts: list[str] = []
        findings: list[Finding] = []

        def visit(path: str, text: str) -> str:
            texts.append(text)
            findings.extend(self.scan(text, path))
            return text

        walk(payload, visit)
        vault = Vault("\x00".join(texts))
        return Inspection(findings, vault, (time.perf_counter() - t0) * 1000)

    @staticmethod
    def apply(payload: object, walk: Walker, inspection: Inspection) -> None:
        """Rewrite payload in place: tokenise/redact findings, leave the rest untouched."""
        by_path: dict[str, list[Finding]] = {}
        for f in inspection.findings:
            if f.action in (Action.TOKENISE, Action.REDACT):
                by_path.setdefault(f.path, []).append(f)
        if not by_path:
            return
        vault = inspection.vault

        def visit(path: str, text: str) -> str:
            fs = by_path.get(path)
            if not fs:
                return text
            out: list[str] = []
            pos = 0
            for f in sorted(fs, key=lambda f: f.start):
                out.append(text[pos : f.start])
                if f.action is Action.TOKENISE:
                    out.append(vault.token(f.rule.label, f.value))
                else:
                    out.append(redaction_marker(f.rule.label))
                pos = f.end
            out.append(text[pos:])
            return "".join(out)

        walk(payload, visit)
