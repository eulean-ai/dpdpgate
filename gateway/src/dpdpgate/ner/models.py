"""Pinned model files: exact revision and sha256 of every file. Fetch once, verify on load."""

from __future__ import annotations

import hashlib
import json
import os
import urllib.request
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ModelSpec:
    name: str
    repo: str
    revision: str
    license: str
    onnx_file: str
    files: dict[str, str]  # path in repo -> sha256

    def url(self, path: str) -> str:
        return f"https://huggingface.co/{self.repo}/resolve/{self.revision}/{path}"


NAMES_MODEL = ModelSpec(
    name="gliner-pii-base-q8",
    repo="knowledgator/gliner-pii-base-v1.0",
    revision="61726e0ad791dcab3e29339bbec3ad42ded65641",
    license="Apache-2.0",
    onnx_file="onnx/model_quint8.onnx",
    files={
        "onnx/model_quint8.onnx": (
            "0514c8fd86d0513ce5351a3267f132b57d5bcd8f99a90d43cde1228092881d19"
        ),
        "tokenizer.json": "ee028763434d18611c1c36356ea1d050e90a9fa94ede57fac48b39f85f818ad1",
        "gliner_config.json": "e33d3da38e0d369fa7574668d3798ca6c7d2b23cba7d628507112eeb426aaccb",
    },
)


class ModelError(Exception):
    pass


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify(spec: ModelSpec, model_dir: Path) -> None:
    """Every pinned file must exist with the pinned hash. Called before loading."""
    for rel, digest in spec.files.items():
        p = model_dir / rel
        if not p.is_file():
            raise ModelError(f"{p} missing; run: dpdpgate models fetch --dir {model_dir}")
        if _sha256(p) != digest:
            raise ModelError(f"{p} does not match its pinned sha256; fetch it again")


def fetch(spec: ModelSpec, model_dir: Path) -> None:
    """Download each pinned file over HTTPS, check its hash, then move it into place."""
    model_dir.mkdir(parents=True, exist_ok=True)
    for rel, digest in spec.files.items():
        dest = model_dir / rel
        if dest.is_file() and _sha256(dest) == digest:
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".part")
        url = spec.url(rel)
        if not url.startswith("https://"):
            raise ModelError(f"refusing non-HTTPS model URL {url}")
        req = urllib.request.Request(url, headers={"User-Agent": "dpdpgate"})  # noqa: S310
        with urllib.request.urlopen(req, timeout=60) as r, tmp.open("wb") as f:  # noqa: S310
            while chunk := r.read(1 << 20):
                f.write(chunk)
        if _sha256(tmp) != digest:
            tmp.unlink()
            raise ModelError(f"{rel}: downloaded file does not match its pinned sha256")
        os.replace(tmp, dest)
    (model_dir / "dpdpgate-model.json").write_text(
        json.dumps(
            {
                "name": spec.name,
                "repo": spec.repo,
                "revision": spec.revision,
                "license": spec.license,
            },
            indent=2,
        )
    )
