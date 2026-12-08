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
4. Try real-looking (fake) text: `dpdpgate ext scan . --text "..."`. It shows each finding's
   action and exactly what the model would receive (or that the request is blocked).

## Rules
- Use ONLY fake data in examples. Never a real customer, patient or employee identifier.
- Ids: every detector, pack and rule id starts with the extension id from `extension.yaml`.
- Patterns are RE2: no lookahead, lookbehind or backreferences. Use `boundary` instead.
- Prefer a check digit (`validate: luhn | verhoeff | gstin | mod97`) over a looser pattern.
  Make valid fake values with `dpdpgate ext checkdigit luhn 400123456` (prints 4001234568).
- Quote YAML strings that contain ': ', e.g. `description: "Format: SH + 7 digits"`.
- `confidence` (detector) is how sure a match is; `min_confidence` (pack rule) is the bar a
  finding must reach for the rule to act. Keep min_confidence at or below confidence.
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
    import os

    from ..catalog import NerOptions, load_catalog

    ner_dir = os.environ.get("DPDPGATE_NER_MODEL_DIR")
    return load_catalog(dirs, NerOptions(Path(ner_dir)) if ner_dir else None)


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
        {
            "id": p.id,
            "version": p.version,
            "rules": [
                {"id": r.id, "detector": r.detector, "action": r.action.value} for r in p.rules
            ],
        }
        for p in cat.packs.values()
    ]
    lines = ["Packs and their rules (use rule ids in policy overrides):"]
    for p in packs:
        lines.append(f"  {p['id']} {p['version']}")
        w = max((len(r["id"]) for r in p["rules"]), default=0)
        lines += [f"    {r['id']:<{w}}  {r['action']:<9} {r['detector']}" for r in p["rules"]]
    lines.append("Detectors:")
    lines += [f"  {d['id']:<28} [{d['label']}]" for d in dets]
    text = "\n".join(lines)
    _out({"detectors": dets, "packs": packs}, a.json, text)
    return 0


def cmd_scan(a: argparse.Namespace) -> int:
    """Inspect text like the gateway does, with every loaded pack (or --packs)."""
    from ..inspect import Inspector
    from ..policy import Policy, compile_policy
    from ..proxy.protocols import OpenAI

    try:
        cat = _load(a.dirs)
        packs = a.packs.split(",") if a.packs else list(cat.packs)
        insp = Inspector(compile_policy(Policy(packs=packs), cat))
    except (ExtensionError, ValueError) as e:
        print(e, file=sys.stderr)
        return 1
    text = a.text if a.text is not None else sys.stdin.read()
    body = {"model": "scan", "messages": [{"role": "user", "content": text}]}
    res = insp.inspect(body, OpenAI.walk_request)
    found = [
        {
            "detector": f.rule.detector,
            "label": f.rule.label,
            "value": f.value,
            "rule": f.rule.rule_id,
            "action": f.action.value,
            "confidence": round(f.confidence, 2),
        }
        for f in res.findings
    ]
    out: dict[str, Any] = {"packs": packs, "decision": res.action.value, "found": found}
    if res.blocking:
        out["blocked_by"] = res.blocking[0].rule.rule_id
        view = f"BLOCKED by {out['blocked_by']}: nothing is sent to the model"
    else:
        Inspector.apply(body, OpenAI.walk_request, res)
        view = str(body["messages"][0]["content"])  # type: ignore[index]
        out["model_sees"] = view
    w = max((len(str(f["rule"])) for f in found), default=0)
    lines = [f"{f['action']:<9} {f['rule']:<{w}}  {f['value']!r}" for f in found] or [
        "nothing found"
    ]
    _out(out, a.json, "\n".join(lines) + f"\ndecision: {out['decision']}\nmodel sees: {view}")
    return 0


def cmd_checkdigit(a: argparse.Namespace) -> int:
    from ..detect.validators import with_check

    fixed = with_check(a.algo, a.value)
    if fixed is None:
        print(f"{a.algo} does not apply to {a.value!r}", file=sys.stderr)
        return 2
    _out({"algo": a.algo, "valid": fixed}, a.json, fixed)
    return 0


def cmd_schema(a: argparse.Namespace) -> int:
    kinds = [a.kind] if a.kind else sorted(SCHEMAS)
    out = {k: SCHEMAS[k].model_json_schema(by_alias=True) for k in kinds}
    for k, v in out.items():
        v["$comment"] = f"DPDP Gate extension schema_version {SCHEMA_VERSION}: {k}"
    print(json.dumps(out[a.kind] if a.kind else out, indent=2))
    return 0


def add_scan_args(c: argparse.ArgumentParser) -> None:
    c.add_argument("dirs", type=Path, nargs="*", default=[], help="extension folders to load")
    c.add_argument("--text", help="text to inspect (default: read stdin)")
    c.add_argument("--packs", help="comma-separated packs (default: all loaded)")
    c.add_argument("--json", action="store_true", help="machine-readable output")
    c.set_defaults(fn=cmd_scan)


def add_parser(sub: Any) -> None:
    add_scan_args(
        sub.add_parser("scan", help="show what DPDP Gate would remove from --text (no key needed)")
    )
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
        (
            "scan",
            cmd_scan,
            "inspect --text (or stdin) like the gateway: actions + what the model sees",
        ),
    ):
        c = es.add_parser(name, help=helptext)
        c.add_argument("dirs", type=Path, nargs="*", default=[])
        c.add_argument("--json", action="store_true", help="machine-readable output")
        if name == "scan":
            c.add_argument("--text")
            c.add_argument("--packs", help="comma-separated packs (default: all loaded)")
        c.set_defaults(fn=fn)

    cd = es.add_parser("checkdigit", help="print VALUE with a correct check digit (for examples)")
    cd.add_argument("algo", choices=["luhn", "verhoeff", "gstin", "mod97"])
    cd.add_argument("value", help="digits; the last digit(s) are replaced")
    cd.add_argument("--json", action="store_true")
    cd.set_defaults(fn=cmd_checkdigit)

    s = es.add_parser("schema", help="print JSON Schema (all file types, or one)")
    s.add_argument("kind", nargs="?", choices=sorted(SCHEMAS))
    s.set_defaults(fn=cmd_schema)
