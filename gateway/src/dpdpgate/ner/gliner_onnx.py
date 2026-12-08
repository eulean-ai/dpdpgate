"""GLiNER span-model inference on onnxruntime, without torch.

Mirrors the reference `gliner` package (UniEncoderSpanProcessor + SpanDecoder, flat NER) for
models exported with span_mode markerV0 and first-subtoken pooling. Equivalence with the
reference implementation is checked by eval/names/parity.py.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# onnxruntime (Linux builds) ships Microsoft telemetry that connects out on session creation.
# A data-protection gateway must not phone home: switch it off before the library loads, and
# again through the API. Checked by tools/no_egress_check.sh (strace, no outbound connects).
os.environ["ORT_DISABLE_TELEMETRY"] = "1"

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

ort.disable_telemetry_events()

WORDS = re.compile(r"\w+(?:[-_]\w+)*|\S")


@dataclass(frozen=True, slots=True)
class Entity:
    start: int  # character offsets into the text
    end: int
    label: str
    score: float


class GlinerOnnx:
    def __init__(self, model_dir: Path, onnx_file: str, threads: int = 2) -> None:
        cfg = json.loads((model_dir / "gliner_config.json").read_text())
        if cfg.get("span_mode") != "markerV0" or cfg.get("subtoken_pooling", "first") != "first":
            raise ValueError("unsupported GLiNER variant (needs markerV0, first-subtoken pooling)")
        self.max_width = int(cfg["max_width"])
        self.ent_token = cfg["ent_token"]
        self.sep_token = cfg["sep_token"]
        self.tok = Tokenizer.from_file(str(model_dir / "tokenizer.json"))
        self.tok.no_truncation()
        self.tok.no_padding()
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = threads
        opts.inter_op_num_threads = 1
        opts.log_severity_level = 3
        self.session = ort.InferenceSession(
            str(model_dir / onnx_file), opts, providers=["CPUExecutionProvider"]
        )

    def predict(self, text: str, labels: list[str], threshold: float = 0.5) -> list[Entity]:
        words = [(m.group(), m.start(), m.end()) for m in WORDS.finditer(text)]
        if not words:
            return []
        prompt: list[str] = []
        for lab in labels:
            prompt += [self.ent_token, lab]
        prompt.append(self.sep_token)
        n_prompt, n = len(prompt), len(words)
        enc = self.tok.encode(prompt + [w for w, _, _ in words], is_pretokenized=True)

        words_mask = []
        prev = None
        for wid in enc.word_ids:
            if wid is None or wid == prev or wid < n_prompt:
                words_mask.append(0)
            else:
                words_mask.append(wid - n_prompt + 1)
            prev = wid

        k = self.max_width
        starts = np.repeat(np.arange(n), k)
        ends = starts + np.tile(np.arange(k), n)
        span_idx = np.stack([starts, ends], axis=1)[None].astype(np.int64)
        span_mask = (ends < n)[None]
        feeds: dict[str, Any] = {
            "input_ids": np.array([enc.ids], dtype=np.int64),
            "attention_mask": np.array([enc.attention_mask], dtype=np.int64),
            "words_mask": np.array([words_mask], dtype=np.int64),
            "text_lengths": np.array([[n]], dtype=np.int64),
            "span_idx": span_idx * span_mask[..., None],
            "span_mask": span_mask,
        }
        logits = self.session.run(None, feeds)[0][0]  # [n, k, classes]
        probs = 1.0 / (1.0 + np.exp(-logits))

        cands = []
        for i, w, c in zip(*np.nonzero(probs > threshold), strict=True):
            if i + w < n:
                cands.append((float(probs[i, w, c]), int(i), int(i + w), int(c)))
        cands.sort(key=lambda x: -x[0])
        chosen: list[tuple[float, int, int, int]] = []
        for cand in cands:  # flat NER: greedy by score, no overlapping spans
            if all(cand[2] < o[1] or o[2] < cand[1] for o in chosen):
                chosen.append(cand)
        chosen.sort(key=lambda x: x[1])
        return [Entity(words[s][1], words[e][2], labels[c], score) for score, s, e, c in chosen]
