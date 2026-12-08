"""Score person-name detectors on eval/names/names.jsonl.

Lenient match = predicted span overlaps a gold name (what matters for tokenising);
exact match = same boundaries, ignoring leading honorifics (Mr., Smt., Dr.) and whitespace.

    uv run --no-project --with 'transformers>=4.57' --with torch --with gliner \
        python eval/names/run.py MODEL [MODEL...]
Models: privacy-filter, gliner-multi-pii, gliner-pii-base, indicner
"""

from __future__ import annotations

import json
import re
import statistics
import sys
import time
from collections import defaultdict
from collections.abc import Callable
from pathlib import Path

Span = tuple[int, int]
Detect = Callable[[str], list[Span]]


def hf_pipeline(model: str, labels: set[str]) -> Detect:
    from transformers import pipeline

    nlp = pipeline("token-classification", model=model, aggregation_strategy="simple", device="cpu")

    def run(text: str) -> list[Span]:
        out = nlp(text)
        return [(int(e["start"]), int(e["end"])) for e in out if e["entity_group"] in labels]

    return run


def gliner(model: str, labels: list[str], threshold: float = 0.5, onnx: str = "") -> Detect:
    from gliner import GLiNER

    kw = {"load_onnx_model": True, "onnx_model_file": onnx} if onnx else {}
    m = GLiNER.from_pretrained(model, **kw)

    def run(text: str) -> list[Span]:
        return [
            (e["start"], e["end"]) for e in m.predict_entities(text, labels, threshold=threshold)
        ]

    return run


MODELS: dict[str, Callable[[], Detect]] = {
    "privacy-filter": lambda: hf_pipeline("openai/privacy-filter", {"private_person"}),
    "gliner-multi-pii": lambda: gliner("urchade/gliner_multi_pii-v1", ["person"]),
    "gliner-pii-base": lambda: gliner("knowledgator/gliner-pii-base-v1.0", ["name"]),
    "gliner-pii-base-onnx-q8": lambda: gliner(
        "knowledgator/gliner-pii-base-v1.0", ["name"], onnx="onnx/model_quint8.onnx"
    ),
    "indicner": lambda: hf_pipeline("ai4bharat/IndicNER", {"PER"}),
}


def tidy(text: str, spans: list[Span]) -> list[Span]:
    """Trim whitespace and merge fragments of one name split by the model's tokenizer."""
    out: list[Span] = []
    for s, e in sorted(spans):
        while s < e and text[s].isspace():
            s += 1
        while e > s and text[e - 1].isspace():
            e -= 1
        if s >= e:
            continue
        if out and (text[out[-1][1] : s].strip() == ""):
            out[-1] = (out[-1][0], e)
        else:
            out.append((s, e))
    return out


HONORIFICS = re.compile(r"^(?:(?:mr|mrs|ms|dr|smt|shri|sri|kumari|km|prof)\.?\s+)+", re.I)


def bare(name: str) -> str:
    """Name without leading honorifics or surrounding dots/spaces, for boundary comparison."""
    return HONORIFICS.sub("", name.strip(" .")).strip(" .")


def overlap(a: Span, b: Span) -> bool:
    return a[0] < b[1] and b[0] < a[1]


def score(name: str, rows: list[dict]) -> dict[str, object]:
    detect = MODELS[name]()
    detect("warm up with Rahul Sharma")
    tp = fp = fn = exact = 0
    by_kind: dict[str, list[int]] = defaultdict(lambda: [0, 0])  # found, total
    neg_fp = 0
    lat = []
    misses: list[str] = []
    for r in rows:
        gold = [(s["start"], s["end"]) for s in r["spans"]]
        t = time.perf_counter()
        pred = tidy(r["text"], detect(r["text"]))
        lat.append((time.perf_counter() - t) * 1000)
        for g in gold:
            hit = [p for p in pred if overlap(p, g)]
            by_kind[r["kind"]][1] += 1
            if hit:
                tp += 1
                by_kind[r["kind"]][0] += 1
                text = r["text"]
                if any(bare(text[p[0] : p[1]]) == bare(text[g[0] : g[1]]) for p in hit):
                    exact += 1
            else:
                fn += 1
                if len(misses) < 12:
                    misses.append(r["text"][g[0] : g[1]])
        for p in pred:
            if not any(overlap(p, g) for g in gold):
                fp += 1
                if r["kind"] == "negative":
                    neg_fp += 1
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    lat.sort()
    return {
        "model": name,
        "precision": round(prec, 3),
        "recall": round(rec, 3),
        "f1": round(2 * prec * rec / max(prec + rec, 1e-9), 3),
        "exact_boundary": round(exact / max(tp, 1), 3),
        "false_pos": fp,
        "false_pos_on_hard_negatives": neg_fp,
        "recall_by_kind": {k: f"{v[0]}/{v[1]}" for k, v in sorted(by_kind.items())},
        "latency_ms_p50": round(statistics.median(lat), 1),
        "latency_ms_p95": round(lat[int(0.95 * (len(lat) - 1))], 1),
        "sample_misses": misses,
    }


def main() -> None:
    rows = [json.loads(x) for x in (Path(__file__).parent / "names.jsonl").read_text().splitlines()]
    for name in sys.argv[1:]:
        try:
            print(json.dumps(score(name, rows), ensure_ascii=False), flush=True)
        except Exception as e:
            print(json.dumps({"model": name, "error": repr(e)[:300]}), flush=True)


if __name__ == "__main__":
    main()
