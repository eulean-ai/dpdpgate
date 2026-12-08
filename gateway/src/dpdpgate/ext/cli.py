"""`dpdpgate ext ...`: create, test and inspect extensions. Every command has --json for agents."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ValidationError

from ..policy import RulePack
from .loader import ExtensionError, core_version
from .schema import SCHEMA_VERSION, DetectorSpec, Manifest

SCHEMAS: dict[str, type[BaseModel]] = {
    "manifest": Manifest,
    "detector": DetectorSpec,
    "pack": RulePack,
}

_MANIFEST = """\
schema_version: 1
id: {id}
version: 0.1.0
requires: ">={core}"
name: {name}
description: Identifiers and rules specific to {name}.
owner: ""
"""

_DETECTOR = """\
# One detector per file. Schema: dpdpgate ext schema detector
id: {id}.customer_id
label: CUSTOMER_ID
description: 10-digit customer number with a Luhn check digit (replace with your own format).
pattern: '\\d{{10}}'
boundary: digit
validate: luhn
confidence: 0.6
context: [customer id, cust id, customer no]
context_confidence: 0.95
require_context: true
examples:
  match:
    - "Customer ID 4001234568 called about a blocked card"
  no_match:
    - "Customer ID 4001234560 has a wrong check digit"
    - "Invoice 4001234568 was paid"
"""

_PACK = """\
# Rules decide what happens to each detector's findings. Schema: dpdpgate ext schema pack
id: {id}
name: {name} rules
version: 0.1.0
description: Internal identifiers of {name}.
rules:
  - id: {id}.customer_id
    detector: {id}.customer_id
    category: customer identifier
    action: tokenise
    min_confidence: 0.9
    reason: Customer numbers link a prompt to a specific customer.
"""

AGENTS_MD = """\
# Writing this DPDP Gate extension (for AI agents and humans)

This folder adds detectors and rules to DPDP Gate. It loads only when every check passes.

## Loop
1. Edit files under `detectors/` (one detector per file) and `packs/`.
2. Run `dpdpgate ext test . --json`. It lists every problem with the file, field and a hint.
3. Fix all problems and repeat until it prints `"ok": true`.
4. Try real-looking (fake) text: `dpdpgate ext scan . --text "..."`.

## Rules
- Use ONLY fake data in examples. Never a real customer, patient or employee identifier.
- Ids: every detector, pack and rule id starts with the extension id from `extension.yaml`.
- Patterns are RE2: no lookahead, lookbehind or backreferences. Use `boundary` instead.
- Prefer a check digit (`validate: luhn | verhoeff | gstin | mod97`) over a looser pattern.
- Weak formats (a plain run of digits) need `require_context: true` and good `context` words.
- Every detector needs `examples.match` and `examples.no_match`. Put near misses in `no_match`:
  wrong check digit, same length but different meaning, the format embedded in a longer number.
- Field reference: `dpdpgate ext schema detector`, `... manifest`, `... pack`.
- Built-in detectors (Aadhaar, PAN, ...) already exist: `dpdpgate ext list`. Do not redefine
  them; reference them from a pack rule if you want a different action.

## Choosing an action
- `tokenise`: the model needs to refer to the value; it gets [LABEL_1] and the answer gets the
  real value back. Default for identifiers.
- `redact`: the model never needs it; replaced with [REDACTED:LABEL] for good.
- `block`: must never leave (credentials, confidential project names); the request is refused.
- `flag`: allowed through, recorded in the audit log.
"""


def _out(obj: Any, as_json: bool, text: str) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False) if as_json else text)


def cmd_new(a: argparse.Namespace) -> int:
    d: Path = a.dir
    if d.exists() and any(d.iterdir()):
        print(f"{d} exists and is not empty", file=sys.stderr)
        return 2
    ext_id = a.id
    name = a.name or ext_id
    try:
        Manifest(schema_version=1, id=ext_id, version="0.1.0", name=name)
    except ValidationError as e:
        print(f"invalid id: {e}", file=sys.stderr)
        return 2
    core = ".".join(core_version().split(".")[:2])
    files = {
        "extension.yaml": _MANIFEST.format(id=ext_id, name=name, core=core),
        "detectors/customer_id.yaml": _DETECTOR.format(id=ext_id),
        "packs/rules.yaml": _PACK.format(id=ext_id, name=name),
        "AGENTS.md": AGENTS_MD,
    }
    for rel, body in files.items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    print(f"created {d}. Next: dpdpgate ext test {d}")
    return 0


def _load(dirs: list[Path]) -> Any:
    from ..catalog import load_catalog

    return load_catalog(dirs)


def cmd_test(a: argparse.Namespace) -> int:
    try:
        cat = _load(a.dirs)
    except ExtensionError as e:
        _out({"ok": False, "extension": str(e.path), "issues": e.as_json()}, a.json, str(e))
        return 1
    summary = [
        {
            "extension": x.manifest.id,
            "version": x.manifest.version,
            "detectors": sorted(x.detectors),
            "packs": sorted(x.packs),
            "examples_passed": x.examples_run,
        }
        for x in cat.extensions
    ]
    lines = [
        f"ok  {s['extension']} {s['version']}: {len(s['detectors'])} detector(s), "
        f"{len(s['packs'])} pack(s), {s['examples_passed']} example(s) passed"
        for s in summary
    ]
    _out({"ok": True, "extensions": summary}, a.json, "\n".join(lines))
    return 0


def cmd_list(a: argparse.Namespace) -> int:
    try:
        cat = _load(a.dirs)
    except ExtensionError as e:
        print(e, file=sys.stderr)
        return 1
    dets = [{"id": k, "label": v.label} for k, v in sorted(cat.detectors.items())]
    packs = [
        {"id": p.id, "version": p.version, "rules": [r.id for r in p.rules]}
        for p in cat.packs.values()
    ]
    text = "detectors:\n" + "\n".join(f"  {d['id']:<28} [{d['label']}]" for d in dets)
    text += "\npacks:\n" + "\n".join(f"  {p['id']} {p['version']}" for p in packs)
    _out({"detectors": dets, "packs": packs}, a.json, text)
    return 0


def cmd_scan(a: argparse.Namespace) -> int:
    from ..detect import resolve_overlaps

    try:
        cat = _load(a.dirs)
    except ExtensionError as e:
        print(e, file=sys.stderr)
        return 1
    text = a.text if a.text is not None else sys.stdin.read()
    spans = resolve_overlaps(s for d in cat.detectors.values() for s in d.detect(text))
    found = [
        {
            "detector": s.detector,
            "label": cat.detectors[s.detector].label,
            "value": s.value,
            "start": s.start,
            "end": s.end,
            "confidence": round(s.confidence, 2),
        }
        for s in spans
    ]
    lines = [f"{f['detector']:<28} {f['value']!r} conf={f['confidence']}" for f in found] or [
        "nothing found"
    ]
    _out({"found": found}, a.json, "\n".join(lines))
    return 0


def cmd_schema(a: argparse.Namespace) -> int:
    schema = SCHEMAS[a.kind].model_json_schema(by_alias=True)
    schema["$comment"] = f"DPDP Gate extension schema_version {SCHEMA_VERSION}"
    print(json.dumps(schema, indent=2))
    return 0


def add_parser(sub: Any) -> None:
    ext = sub.add_parser("ext", help="create, test and inspect extensions")
    es = ext.add_subparsers(dest="ext_cmd", required=True)

    n = es.add_parser("new", help="scaffold an extension folder (includes AGENTS.md)")
    n.add_argument("dir", type=Path)
    n.add_argument("--id", required=True, help="extension id, e.g. acme.bank")
    n.add_argument("--name", help="human readable name")
    n.set_defaults(fn=cmd_new)

    for name, fn, helptext in (
        ("test", cmd_test, "validate extensions and run every example"),
        ("list", cmd_list, "list detectors and packs (built-in + given extensions)"),
        ("scan", cmd_scan, "run all detectors on --text (or stdin) and show findings"),
    ):
        c = es.add_parser(name, help=helptext)
        c.add_argument("dirs", type=Path, nargs="*", default=[])
        c.add_argument("--json", action="store_true", help="machine-readable output")
        if name == "scan":
            c.add_argument("--text")
        c.set_defaults(fn=fn)

    s = es.add_parser("schema", help="print the JSON Schema for a file type")
    s.add_argument("kind", choices=sorted(SCHEMAS))
    s.set_defaults(fn=cmd_schema)
