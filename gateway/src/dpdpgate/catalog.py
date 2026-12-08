"""Everything detection can use: built-in detectors and packs plus loaded extensions."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from .detect import Detector, all_detectors
from .ext.loader import Extension, ExtensionError, Issue, load_extension
from .policy import RulePack, load_builtin_packs, load_pack_file


@dataclass(frozen=True)
class Catalog:
    detectors: dict[str, Detector]
    packs: dict[str, RulePack]
    extensions: tuple[Extension, ...] = field(default=())


def extension_folders(dirs: Sequence[Path]) -> list[Path]:
    """Each entry is an extension folder, or a folder of extension folders."""
    out: list[Path] = []
    for d in dirs:
        if (d / "extension.yaml").is_file():
            out.append(d)
        elif d.is_dir():
            out += sorted(p for p in d.iterdir() if (p / "extension.yaml").is_file())
        else:
            raise ExtensionError(d, [Issue(str(d), "extension directory does not exist")])
    return out


@dataclass(frozen=True)
class NerOptions:
    model_dir: Path
    threads: int = 2
    max_chars: int = 20_000


def load_catalog(extension_dirs: Sequence[Path] = (), ner: NerOptions | None = None) -> Catalog:
    detectors = all_detectors()
    packs = load_builtin_packs()
    if ner is not None:
        try:
            from .ner.detector import PersonDetector
        except ImportError as e:
            raise RuntimeError(f"name detection needs the ner extra: {e}") from None
        det = PersonDetector(ner.model_dir, ner.threads, ner.max_chars)
        detectors[det.id] = det
        pack = load_pack_file(Path(__file__).with_name("ner") / "names.yaml", detectors)
        packs[pack.id] = pack
    loaded: list[Extension] = []
    ids: set[str] = set()
    for folder in extension_folders(extension_dirs):
        ext = load_extension(folder, detectors)
        if ext.manifest.id in ids:
            raise ExtensionError(
                folder, [Issue("extension.yaml", f"duplicate extension id {ext.manifest.id}", "id")]
            )
        clash = sorted(set(ext.packs) & set(packs))
        if clash:
            raise ExtensionError(folder, [Issue("packs", f"pack id already loaded: {clash}")])
        ids.add(ext.manifest.id)
        detectors |= ext.detectors
        packs |= ext.packs
        loaded.append(ext)
    return Catalog(detectors, packs, tuple(loaded))
