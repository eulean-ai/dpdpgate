"""Detectors defined in YAML. Patterns run on RE2 (linear time, no catastrophic backtracking)."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

import re2

from ..detect.base import Span, context_words, has_context
from ..detect.validators import NAMED
from .schema import DetectorSpec

_BOUNDARY: dict[str, Callable[[str], bool]] = {
    "alnum": str.isalnum,
    "digit": str.isdigit,
    "word": lambda c: c.isalnum() or c == "_",
}
_SEPARATORS = re.compile(r"[\s.\-]")


def compile_pattern(spec: DetectorSpec) -> Any:
    """Raises re2.error with RE2's message on an unsupported or invalid pattern."""
    return re2.compile(("(?i)" if spec.ignore_case else "") + spec.pattern)


class DeclarativeDetector:
    def __init__(self, spec: DetectorSpec) -> None:
        self.spec = spec
        self.id = spec.id
        self.label = spec.label
        self._re = compile_pattern(spec)
        self._edge = _BOUNDARY.get(spec.boundary)
        self._check = None if spec.validate_with == "none" else NAMED[spec.validate_with]
        self._ctx = context_words(*spec.context) if spec.context else None

    def _normalise(self, s: str) -> str:
        if self.spec.normalize == "digits":
            return "".join(c for c in s if c.isdigit())
        if self.spec.normalize == "strip_separators":
            return _SEPARATORS.sub("", s)
        return s

    def candidates(self, text: str) -> list[tuple[int, int]]:
        """Pattern + boundary matches, before check digit and context. Used for diagnostics."""
        out = []
        for m in self._re.finditer(text):
            s, e = m.start(), m.end()
            if s == e:
                continue
            if self._edge and (
                (s > 0 and self._edge(text[s - 1])) or (e < len(text) and self._edge(text[e]))
            ):
                continue
            out.append((s, e))
        return out

    def passes_check(self, value: str) -> bool:
        return self._check is None or self._check(self._normalise(value))

    def normalised(self, value: str) -> str:
        return self._normalise(value)

    def detect(self, text: str) -> list[Span]:
        out: list[Span] = []
        sp = self.spec
        for s, e in self.candidates(text):
            value = text[s:e]
            if not self.passes_check(value):
                continue
            ctx = has_context(text, s, e, self._ctx, sp.context_window)
            if sp.require_context and not ctx:
                continue
            conf = sp.confidence
            if ctx and sp.context_confidence is not None:
                conf = max(conf, sp.context_confidence)
            out.append(Span(s, e, self.id, conf, value))
        return out
