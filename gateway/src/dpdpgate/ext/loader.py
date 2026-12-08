"""Load and verify extension folders.

An extension folder:
    extension.yaml        Manifest
    detectors/*.yaml      one DetectorSpec per file
    packs/*.yaml          RulePack files (same format as built-in packs)

Every problem is reported as an Issue with the file, the field and a hint, so an agent (or a
person) can fix all of them in one pass. Nothing loads unless there are no issues.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as pkg_version
from pathlib import Path
from typing import Any

import re2
import yaml
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import Version
from pydantic import BaseModel, ValidationError

from ..detect.base import Detector
from ..detect.validators import with_check
from ..policy import RulePack
from .declarative import DeclarativeDetector, compile_pattern
from .schema import DetectorSpec, Manifest

MAX_FILE_BYTES = 256 * 1024


def core_version() -> str:
    try:
        return pkg_version("dpdpgate")
    except PackageNotFoundError:  # running from a source tree without install
        return "0.0.0"


@dataclass(frozen=True, slots=True)
class Issue:
    file: str
    message: str
    field: str = ""
    hint: str = ""

    def __str__(self) -> str:
        where = f"{self.file}" + (f" [{self.field}]" if self.field else "")
        return f"{where}: {self.message}" + (f"\n    hint: {self.hint}" if self.hint else "")


class ExtensionError(Exception):
    def __init__(self, path: Path, issues: list[Issue]) -> None:
        self.path, self.issues = path, issues
        super().__init__(
            f"extension {path} has {len(issues)} issue(s):\n" + "\n".join(map(str, issues))
        )

    def as_json(self) -> list[dict[str, str]]:
        return [asdict(i) for i in self.issues]


@dataclass(frozen=True)
class Extension:
    path: Path
    manifest: Manifest
    detectors: dict[str, Detector] = field(default_factory=dict)
    packs: dict[str, RulePack] = field(default_factory=dict)
    examples_run: int = 0


def _hint_for(model: type[BaseModel], loc: tuple[Any, ...]) -> str:
    """Use the schema's own field description as the hint."""
    if loc and isinstance(loc[0], str):
        for name, f in model.model_fields.items():
            if loc[0] in (name, f.alias):
                return f.description or ""
    return ""


def _parse(model: type[BaseModel], path: Path, rel: str, issues: list[Issue]) -> Any:
    if path.stat().st_size > MAX_FILE_BYTES:
        issues.append(Issue(rel, f"file larger than {MAX_FILE_BYTES // 1024} KB"))
        return None
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as e:
        issues.append(
            Issue(
                rel,
                f"not valid YAML: {e}",
                hint="Quote string values that contain ': ' or start with a special character, "
                'e.g. description: "Format: SH + 7 digits".',
            )
        )
        return None
    if not isinstance(raw, dict):
        issues.append(Issue(rel, "expected a YAML mapping at the top level"))
        return None
    try:
        return model.model_validate(raw)
    except ValidationError as e:
        for err in e.errors():
            loc = tuple(err["loc"])
            issues.append(Issue(rel, err["msg"], ".".join(map(str, loc)), _hint_for(model, loc)))
        return None


def _why_no_match(det: DeclarativeDetector, spec: DetectorSpec, text: str) -> tuple[str, str]:
    """Explain a failed match example as precisely as possible (agents fix what they are told)."""
    cands = det.candidates(text)
    if not cands:
        return (
            "example should match but the pattern found nothing",
            "Check the pattern against the example and 'boundary' (a match touching letters or "
            "digits on either side is rejected by default).",
        )
    s, e = cands[0]
    value = text[s:e]
    if not det.passes_check(value):
        fixed = with_check(spec.validate_with, det.normalised(value))
        tip = (
            f"With a valid check digit the value would be {fixed!r}."
            if fixed
            else f"Compute one with: dpdpgate ext checkdigit {spec.validate_with} <value>"
        )
        return (f"pattern matched {value!r} but it fails the {spec.validate_with} check", tip)
    return (
        f"pattern matched {value!r} but no context word is nearby (require_context is true)",
        f"Put one of {spec.context} within {spec.context_window} characters of the value.",
    )


def _in_namespace(ident: str, ns: str) -> bool:
    return ident == ns or ident.startswith(ns + ".")


def load_extension(path: Path, known_detectors: Mapping[str, Detector]) -> Extension:
    """Load one extension. known_detectors: built-ins plus earlier extensions (for pack rules)."""
    issues: list[Issue] = []
    mpath = path / "extension.yaml"
    if not mpath.is_file():
        raise ExtensionError(
            path, [Issue("extension.yaml", "missing", hint="Run: dpdpgate ext new")]
        )
    manifest: Manifest | None = _parse(Manifest, mpath, "extension.yaml", issues)
    if manifest is None:
        raise ExtensionError(path, issues)
    ns = manifest.id

    try:
        if Version(core_version()) not in SpecifierSet(manifest.requires):
            issues.append(
                Issue(
                    "extension.yaml",
                    f"requires DPDP Gate {manifest.requires}, this is {core_version()}",
                    "requires",
                )
            )
    except InvalidSpecifier:
        issues.append(
            Issue(
                "extension.yaml",
                "not a valid version specifier",
                "requires",
                "PEP 440, e.g. '>=0.2,<1'",
            )
        )

    detectors: dict[str, Detector] = {}
    examples = 0
    failed_detector_files = 0
    for f in sorted((path / "detectors").glob("*.yaml")):
        rel = f"detectors/{f.name}"
        spec: DetectorSpec | None = _parse(DetectorSpec, f, rel, issues)
        if spec is None:
            failed_detector_files += 1
            continue
        if not spec.id.startswith(ns + "."):
            issues.append(Issue(rel, f"id must start with '{ns}.'", "id"))
            continue
        if spec.id in detectors or spec.id in known_detectors:
            issues.append(Issue(rel, f"duplicate detector id {spec.id}", "id"))
            continue
        try:
            compile_pattern(spec)
        except re2.error as e:
            issues.append(
                Issue(
                    rel,
                    f"pattern does not compile: {e}",
                    "pattern",
                    "RE2 syntax: no lookahead/lookbehind or backreferences; "
                    "use 'boundary' to avoid matching inside longer tokens.",
                )
            )
            continue
        det = DeclarativeDetector(spec)
        for i, text in enumerate(spec.examples.match):
            examples += 1
            if not det.detect(text):
                msg, hint = _why_no_match(det, spec, text)
                issues.append(Issue(rel, msg, f"examples.match.{i}", hint))
        for i, text in enumerate(spec.examples.no_match):
            examples += 1
            found = det.detect(text)
            if found:
                issues.append(
                    Issue(
                        rel,
                        f"example must not match but found {found[0].value!r}",
                        f"examples.no_match.{i}",
                        "Tighten the pattern, add 'validate', or set 'require_context'.",
                    )
                )
        detectors[spec.id] = det

    packs: dict[str, RulePack] = {}
    visible = {**known_detectors, **detectors}
    for f in sorted((path / "packs").glob("*.yaml")):
        rel = f"packs/{f.name}"
        pack: RulePack | None = _parse(RulePack, f, rel, issues)
        if pack is None:
            continue
        if not _in_namespace(pack.id, ns):
            issues.append(Issue(rel, f"pack id must be '{ns}' or start with '{ns}.'", "id"))
        if pack.id in packs:
            issues.append(Issue(rel, f"duplicate pack id {pack.id}", "id"))
        for i, r in enumerate(pack.rules):
            if not r.id.startswith(ns + "."):
                issues.append(Issue(rel, f"rule id must start with '{ns}.'", f"rules.{i}.id"))
            if r.detector not in visible:
                issues.append(
                    Issue(
                        rel,
                        f"unknown detector {r.detector}",
                        f"rules.{i}.detector",
                        (
                            "A detector file in this extension failed to load (see the issues "
                            "above); fix it first."
                            if failed_detector_files
                            else "Use a detector id from this extension's detectors/ or a "
                            "built-in one (dpdpgate ext list)."
                        ),
                    )
                )
        packs[pack.id] = pack

    if not detectors and not packs and not issues:
        issues.append(Issue(".", "extension has no detectors/*.yaml and no packs/*.yaml"))
    if issues:
        raise ExtensionError(path, issues)
    return Extension(path, manifest, detectors, packs, examples)
