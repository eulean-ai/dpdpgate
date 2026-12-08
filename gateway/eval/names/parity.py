"""Check that dpdpgate.ner.gliner_onnx gives the same entities as the reference gliner package.

uv run --no-project --python 3.12 --with gliner --with onnxruntime --with tokenizers \
    --with sentencepiece --with protobuf --with pyyaml --with pydantic python eval/names/parity.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from gliner import GLiNER
from huggingface_hub import snapshot_download

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from dpdpgate.ner.gliner_onnx import GlinerOnnx

REPO, REV, ONNX = "knowledgator/gliner-pii-base-v1.0", None, "onnx/model_quint8.onnx"
with open(Path(__file__).with_name("names.jsonl")) as f:
    rows = [json.loads(line) for line in f]
ref = GLiNER.from_pretrained(REPO, load_onnx_model=True, onnx_model_file=ONNX)
ours = GlinerOnnx(Path(snapshot_download(REPO)), ONNX)
same = diff = 0
for r in rows:
    t = r["text"]
    a = [(e["start"], e["end"], round(e["score"], 3)) for e in ref.predict_entities(t, ["name"])]
    b = [(e.start, e.end, round(e.score, 3)) for e in ours.predict(t, ["name"])]
    if a == b:
        same += 1
    else:
        diff += 1
        if diff <= 5:
            print("DIFF", t[:80], a, b)
print(f"identical {same}/{len(rows)}")
