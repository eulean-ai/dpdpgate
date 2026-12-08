"""Accuracy gate for name detection (CI). Fails if precision or recall drop below the floor.

DPDPGATE_NER_MODEL_DIR=DIR uv run python eval/names/check.py
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from dpdpgate.ner.detector import PersonDetector

MIN_PRECISION, MIN_RECALL = 0.99, 0.97

det = PersonDetector(Path(os.environ["DPDPGATE_NER_MODEL_DIR"]))
tp = fp = fn = 0
with open(Path(__file__).with_name("names.jsonl")) as f:
    for line in f:
        row = json.loads(line)
        pred = det.detect(row["text"])
        for g in row["spans"]:
            if any(p.start < g["end"] and g["start"] < p.end for p in pred):
                tp += 1
            else:
                fn += 1
        fp += sum(
            not any(p.start < g["end"] and g["start"] < p.end for g in row["spans"]) for p in pred
        )
precision, recall = tp / max(tp + fp, 1), tp / max(tp + fn, 1)
print(f"precision {precision:.3f} (min {MIN_PRECISION})  recall {recall:.3f} (min {MIN_RECALL})")
sys.exit(0 if precision >= MIN_PRECISION and recall >= MIN_RECALL else 1)
