"""Person-name detector backed by a GLiNER model on onnxruntime (CPU)."""

from __future__ import annotations

from pathlib import Path

from ..detect.base import DetectionRefused, Span
from .gliner_onnx import WORDS, Entity, GlinerOnnx
from .models import NAMES_MODEL, verify

WINDOW_WORDS = 200  # model trained on short passages; long texts go in overlapping windows
STRIDE_WORDS = 160


class PersonDetector:
    id = "ner.person"
    label = "PERSON"
    offload = True  # CPU-heavy: the gateway runs inspection in a worker thread

    def __init__(
        self, model_dir: Path, threads: int = 2, max_chars: int = 20_000, threshold: float = 0.4
    ) -> None:
        verify(NAMES_MODEL, model_dir)
        self._model = GlinerOnnx(model_dir, NAMES_MODEL.onnx_file, threads=threads)
        self._max_chars = max_chars
        self._threshold = threshold

    def detect(self, text: str) -> list[Span]:
        if len(text) > self._max_chars:
            raise DetectionRefused(
                f"text of {len(text)} characters is over the name-detection limit "
                f"({self._max_chars}); split the request or raise DPDPGATE_NER_MAX_CHARS"
            )
        starts = [m.start() for m in WORDS.finditer(text)]
        if not starts:
            return []
        found: list[Entity] = []
        i = 0
        while True:
            lo = starts[i]
            j = i + WINDOW_WORDS
            hi = starts[j] if j < len(starts) else len(text)
            for e in self._model.predict(text[lo:hi], ["name"], self._threshold):
                found.append(Entity(e.start + lo, e.end + lo, e.label, e.score))
            if j >= len(starts):
                break
            i += STRIDE_WORDS
        kept: list[Entity] = []
        for e in sorted(found, key=lambda x: -x.score):  # windows overlap: keep the best
            if all(e.end <= k.start or k.end <= e.start for k in kept):
                kept.append(e)
        return [
            Span(e.start, e.end, self.id, e.score, text[e.start : e.end])
            for e in sorted(kept, key=lambda x: x.start)
        ]
