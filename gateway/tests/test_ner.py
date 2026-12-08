"""Name detection: windowing, fail-closed limits, gateway offload, model pinning.

Fast tests use a fake model. Tests with the real model run when DPDPGATE_TEST_NER_MODEL_DIR
points at a folder from `dpdpgate models fetch`.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from dpdpgate.catalog import Catalog, NerOptions, load_catalog
from dpdpgate.detect.base import DetectionRefused, Span
from dpdpgate.ner import models
from dpdpgate.ner.detector import PersonDetector
from dpdpgate.ner.gliner_onnx import Entity
from dpdpgate.policy import Policy, compile_policy, load_pack_file
from tests.conftest import CATALOG
from tests.test_gateway import openai_body, upstream_text

NAMES_YAML = Path(__file__).resolve().parents[1] / "src" / "dpdpgate" / "ner" / "names.yaml"
FAKE_NAMES = re.compile(r"Asha Rao|Vikram Sethi")


class FakeModel:
    """Finds two fixed names; records the windows it was given and the calling thread."""

    def __init__(self) -> None:
        self.windows: list[str] = []
        self.threads: set[str] = set()

    def predict(self, text: str, labels: list[str], threshold: float = 0.5) -> list[Entity]:
        self.windows.append(text)
        self.threads.add(threading.current_thread().name)
        return [Entity(m.start(), m.end(), "name", 0.9) for m in FAKE_NAMES.finditer(text)]


def fake_detector(max_chars: int = 20_000) -> tuple[PersonDetector, FakeModel]:
    det = object.__new__(PersonDetector)
    fake = FakeModel()
    det._model = fake  # type: ignore[assignment]
    det._max_chars = max_chars
    det._threshold = 0.4
    return det, fake


def catalog_with(det: PersonDetector) -> Catalog:
    detectors = {**CATALOG.detectors, det.id: det}
    names = load_pack_file(NAMES_YAML, detectors)
    return Catalog(detectors, {**CATALOG.packs, names.id: names})


# ---------------------------------------------------------------- detector


def test_long_text_is_windowed_without_losing_or_duplicating_names() -> None:
    det, fake = fake_detector()
    filler = " ".join(f"word{i}" for i in range(190))
    text = f"Asha Rao {filler} Vikram Sethi signed. {filler} Asha Rao again."
    spans = det.detect(text)
    assert len(fake.windows) > 1  # really windowed
    assert [s.value for s in spans] == ["Asha Rao", "Vikram Sethi", "Asha Rao"]
    assert all(text[s.start : s.end] == s.value for s in spans)
    assert len({(s.start, s.end) for s in spans}) == 3


def test_text_over_the_limit_is_refused_not_skipped() -> None:
    det, _ = fake_detector(max_chars=50)
    with pytest.raises(DetectionRefused, match="name-detection limit"):
        det.detect("x" * 51)
    assert det.detect("") == []


def test_names_pack_without_model_gives_setup_hint() -> None:
    with pytest.raises(ValueError, match="DPDPGATE_NER_MODEL_DIR"):
        compile_policy(Policy(packs=["dpdp", "names"]), CATALOG)


# ---------------------------------------------------------------- gateway


async def test_gateway_tokenises_names_off_the_event_loop(
    harness_factory: Callable[..., Any],
) -> None:
    det, fake = fake_detector()
    async for h in harness_factory({"hr": {"packs": ["dpdp", "names"]}}, catalog=catalog_with(det)):
        r = await h.client.post(
            "/v1/chat/completions",
            json=openai_body("Offer letter for Asha Rao, PAN RXYPY7973A"),
            headers=h.headers("hr"),
        )
        assert r.status_code == 200, r.text
        sent = upstream_text(h)
        assert "Asha Rao" not in sent and "[PERSON_1]" in sent and "RXYPY7973A" not in sent
        assert "Asha Rao" in r.json()["choices"][0]["message"]["content"]
        assert threading.main_thread().name not in fake.threads


async def test_gateway_refuses_text_too_long_for_names(
    harness_factory: Callable[..., Any],
) -> None:
    det, _ = fake_detector(max_chars=100)
    async for h in harness_factory({"hr": {"packs": ["names"]}}, catalog=catalog_with(det)):
        before = len(h.received)
        r = await h.client.post(
            "/v1/chat/completions", json=openai_body("a" * 200), headers=h.headers("hr")
        )
        assert r.status_code == 413 and "name-detection limit" in r.text
        assert len(h.received) == before


# ---------------------------------------------------------------- model pinning


def spec_for(files: dict[str, bytes]) -> models.ModelSpec:
    return models.ModelSpec(
        name="t",
        repo="org/model",
        revision="abc",
        license="Apache-2.0",
        onnx_file="m.onnx",
        files={k: hashlib.sha256(v).hexdigest() for k, v in files.items()},
    )


def test_verify_rejects_missing_and_tampered_files(tmp_path: Path) -> None:
    spec = spec_for({"m.onnx": b"weights"})
    with pytest.raises(models.ModelError, match="missing"):
        models.verify(spec, tmp_path)
    (tmp_path / "m.onnx").write_bytes(b"tampered")
    with pytest.raises(models.ModelError, match="sha256"):
        models.verify(spec, tmp_path)
    (tmp_path / "m.onnx").write_bytes(b"weights")
    models.verify(spec, tmp_path)


def test_fetch_checks_hash_before_installing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec = spec_for({"m.onnx": b"weights"})
    served = {"body": b"evil"}
    urls: list[str] = []

    def fake_urlopen(req: Any, timeout: float) -> io.BytesIO:
        urls.append(req.full_url)
        return io.BytesIO(served["body"])

    monkeypatch.setattr(models.urllib.request, "urlopen", fake_urlopen)
    with pytest.raises(models.ModelError, match="does not match"):
        models.fetch(spec, tmp_path)
    assert not (tmp_path / "m.onnx").exists() and not (tmp_path / "m.onnx.part").exists()

    served["body"] = b"weights"
    models.fetch(spec, tmp_path)
    models.verify(spec, tmp_path)
    assert urls[-1] == "https://huggingface.co/org/model/resolve/abc/m.onnx"


# ---------------------------------------------------------------- real model (optional)

REAL = os.environ.get("DPDPGATE_TEST_NER_MODEL_DIR")


@pytest.mark.skipif(not REAL, reason="set DPDPGATE_TEST_NER_MODEL_DIR to run")
def test_real_model_finds_indian_names_and_skips_look_alikes() -> None:
    cat = load_catalog(ner=NerOptions(Path(REAL or "")))
    spans: list[Span] = cat.detectors["ner.person"].detect(
        "Patient Mrs. Harpreet Kaur Sandhu was referred by Dr. Venkatesh Iyer. "
        "Ship via Bharat Petroleum, near Gandhi Nagar."
    )
    values = [s.value for s in spans]
    assert any("Harpreet Kaur Sandhu" in v for v in values)
    assert any("Venkatesh Iyer" in v for v in values)
    assert not any("Bharat" in v or "Gandhi" in v for v in values)


async def test_long_response_is_audited_without_names_not_crashed(
    harness_factory: Callable[..., Any],
) -> None:
    det, fake = fake_detector(max_chars=255)
    pol = {"hr": {"packs": ["dpdp", "names"], "inspect_response": True}}
    async for h in harness_factory(pol, catalog=catalog_with(det)):
        # prompt: 249 chars (allowed). Response "You said: [PERSON_1] bbb...": 261 chars (over)
        r = await h.client.post(
            "/v1/chat/completions",
            json=openai_body("Asha Rao " + "b" * 240),
            headers=h.headers("hr"),
        )
        assert r.status_code == 200, r.text
        ev = h.sink.events[-1]
        assert ev.error == "response_not_scanned_by:ner.person"
        assert threading.main_thread().name not in fake.threads
