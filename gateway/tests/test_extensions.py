"""Extensions: loading, verification errors (what agents see), safety, and end-to-end use."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from dpdpgate.catalog import load_catalog
from dpdpgate.cli import main as cli
from dpdpgate.ext.loader import ExtensionError
from dpdpgate.policy import Action, Policy, compile_policy
from tests.test_gateway import openai_body, upstream_text

EXAMPLE = Path(__file__).resolve().parents[2] / "examples" / "extensions" / "acme-bank"

MANIFEST = "schema_version: 1\nid: t.ext\nversion: 0.1.0\nname: T\n"
GOOD_DET = """\
id: t.ext.emp
label: EMPLOYEE_ID
pattern: 'EMP\\d{6}'
examples:
  match: ["badge EMP123456 lost"]
  no_match: ["EMP12345 short"]
"""


def make_ext(root: Path, files: dict[str, str]) -> Path:
    for rel, body in {"extension.yaml": MANIFEST, **files}.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body)
    return root


def issues(root: Path) -> list[dict[str, str]]:
    with pytest.raises(ExtensionError) as e:
        load_catalog([root])
    return e.value.as_json()


# ---------------------------------------------------------------- the shipped example


def test_example_extension_loads_and_detects() -> None:
    cat = load_catalog([EXAMPLE])
    (ext,) = cat.extensions
    assert ext.manifest.id == "acme.bank" and ext.examples_run == 9
    assert {"acme.bank.cif", "acme.bank.loan_account", "acme.bank.codename"} <= set(cat.detectors)
    assert "in.aadhaar" in cat.detectors and "acme.bank" in cat.packs


def test_parent_folder_of_extensions_is_accepted() -> None:
    assert [x.manifest.id for x in load_catalog([EXAMPLE.parent]).extensions] == ["acme.bank"]


async def test_extension_rules_apply_end_to_end(harness_factory: Callable[..., Any]) -> None:
    cat = load_catalog([EXAMPLE])
    pol = {"bank": {"packs": ["dpdp", "secrets", "acme.bank"]}}
    async for h in harness_factory(pol, catalog=cat):
        r = await h.client.post(
            "/v1/chat/completions",
            json=openai_body("Close CIF4001234568 loan LNHL20481234 today"),
            headers=h.headers("bank"),
        )
        assert r.status_code == 200, r.text
        sent = upstream_text(h)
        assert "4001234568" not in sent and "[CUSTOMER_ID_1]" in sent
        assert "LNHL20481234" not in sent and "[LOAN_ACCOUNT_1]" in sent
        # the mock echoes the prompt: real values are restored for the client
        answer = r.json()["choices"][0]["message"]["content"]
        assert "CIF4001234568" in answer and "LNHL20481234" in answer

        before = len(h.received)
        r = await h.client.post(
            "/v1/chat/completions",
            json=openai_body("Draft a press note on Project Garuda"),
            headers=h.headers("bank"),
        )
        assert r.status_code == 403
        msg = r.json()["error"]["message"]
        assert "acme.bank.codename" in msg and "Garuda" not in msg
        assert len(h.received) == before  # nothing reached the provider


def test_extension_cannot_weaken_a_builtin_rule(tmp_path: Path) -> None:
    root = make_ext(
        tmp_path / "weak",
        {
            "packs/p.yaml": """\
id: t.ext
name: weak
version: "1"
rules:
  - id: t.ext.aadhaar_ok
    detector: in.aadhaar
    category: x
    action: allow
    min_confidence: 0.5
    reason: try to let Aadhaar through
"""
        },
    )
    cat = load_catalog([root])
    c = compile_policy(Policy(packs=["dpdp", "t.ext"]), cat)
    strictest = max(c.by_detector["in.aadhaar"], key=lambda r: r.action.severity)
    assert strictest.action is Action.TOKENISE


# ---------------------------------------------------------------- errors agents get


def test_failing_examples_are_reported_with_field_and_hint(tmp_path: Path) -> None:
    root = make_ext(
        tmp_path / "e",
        {
            "detectors/emp.yaml": GOOD_DET.replace(
                "badge EMP123456 lost", "badge EMP12 lost"
            ).replace("EMP12345 short", "EMP654321 should not match"),
        },
    )
    got = issues(root)
    fields = {i["field"] for i in got}
    assert fields == {"examples.match.0", "examples.no_match.0"}
    assert all(i["file"] == "detectors/emp.yaml" and i["hint"] for i in got)


def test_lookaround_pattern_rejected_with_re2_hint(tmp_path: Path) -> None:
    det = GOOD_DET.replace("'EMP\\d{6}'", "'(?<!X)EMP\\d{6}'")
    (i,) = issues(make_ext(tmp_path / "e", {"detectors/emp.yaml": det}))
    assert i["field"] == "pattern" and "boundary" in i["hint"]


def test_schema_errors_carry_field_descriptions_as_hints(tmp_path: Path) -> None:
    det = GOOD_DET.replace("label: EMPLOYEE_ID", "label: employee id").replace(
        "examples:", "colour: blue\nexamples:"
    )
    got = {i["field"]: i for i in issues(make_ext(tmp_path / "e", {"detectors/emp.yaml": det}))}
    assert "label" in got and "Placeholder label" in got["label"]["hint"]
    assert "colour" in got


def test_namespace_unknown_detector_and_version_checks(tmp_path: Path) -> None:
    root = make_ext(
        tmp_path / "e",
        {
            "extension.yaml": MANIFEST + 'requires: ">=99"\n',
            "detectors/emp.yaml": GOOD_DET.replace("id: t.ext.emp", "id: other.emp"),
            "packs/p.yaml": """\
id: someone.else
name: p
version: "1"
rules:
  - id: t.ext.r
    detector: t.ext.missing
    category: x
    action: flag
    min_confidence: 0.5
    reason: r
""",
        },
    )
    msgs = " | ".join(f"{i['file']}:{i['field']}:{i['message']}" for i in issues(root))
    assert "requires DPDP Gate >=99" in msgs
    assert "detectors/emp.yaml:id:id must start with 't.ext.'" in msgs
    assert "packs/p.yaml:id:pack id must be 't.ext'" in msgs
    assert "unknown detector t.ext.missing" in msgs


def test_redefining_a_builtin_detector_or_pack_is_rejected(tmp_path: Path) -> None:
    root = make_ext(
        tmp_path / "e",
        {"packs/p.yaml": "id: t.ext\nname: p\nversion: '1'\nrules: []\n"},
    )
    load_catalog([root])  # fine on its own
    dup = make_ext(
        tmp_path / "dup", {"packs/p.yaml": "id: t.ext\nname: p\nversion: '1'\nrules: []\n"}
    )
    with pytest.raises(ExtensionError, match="duplicate extension id"):
        load_catalog([root, dup])


def test_bad_yaml_and_oversize_files(tmp_path: Path) -> None:
    root = make_ext(tmp_path / "e", {"detectors/a.yaml": "- just\n- a list\n"})
    assert "mapping" in issues(root)[0]["message"]
    (root / "detectors" / "a.yaml").write_text("x: " + "y" * 300_000)
    assert "larger than" in issues(root)[0]["message"]


def test_missing_manifest_and_missing_dir(tmp_path: Path) -> None:
    (tmp_path / "empty").mkdir()
    (tmp_path / "empty" / "extension.yaml").write_text(MANIFEST)
    assert "no detectors" in issues(tmp_path / "empty")[0]["message"]
    with pytest.raises(ExtensionError, match="does not exist"):
        load_catalog([tmp_path / "nope"])


# ---------------------------------------------------------------- safety


def test_catastrophic_pattern_runs_in_linear_time(tmp_path: Path) -> None:
    det = """\
id: t.ext.evil
label: EVIL
pattern: '(a+)+$'
boundary: none
examples:
  match: ["aaa"]
  no_match: ["bbb"]
"""
    cat = load_catalog([make_ext(tmp_path / "e", {"detectors/evil.yaml": det})])
    t = time.perf_counter()
    cat.detectors["t.ext.evil"].detect("a" * 100_000 + "b")
    assert time.perf_counter() - t < 0.5  # Python's re would take effectively forever


# ---------------------------------------------------------------- CLI (agent loop)


def test_cli_new_test_scan_schema(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    d = tmp_path / "mine"
    assert cli(["ext", "new", str(d), "--id", "my.org"]) == 0
    assert (d / "AGENTS.md").read_text().startswith("# Writing this DPDP Gate extension")
    capsys.readouterr()

    assert cli(["ext", "test", str(d), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] and out["extensions"][0]["examples_passed"] == 3

    assert cli(["ext", "scan", str(d), "--json", "--text", "Customer ID 4001234568"]) == 0
    found = json.loads(capsys.readouterr().out)["found"]
    assert [f["detector"] for f in found] == ["my.org.customer_id"]

    (d / "detectors" / "customer_id.yaml").write_text("id: my.org.x\n")
    assert cli(["ext", "test", str(d), "--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert not out["ok"] and {i["field"] for i in out["issues"]} >= {"label", "pattern"}

    assert cli(["ext", "schema", "detector"]) == 0
    schema = json.loads(capsys.readouterr().out)
    assert "validate" in schema["properties"] and schema["properties"]["pattern"]["description"]


# ------------------------------------------------------------- precise hints (agent trial)


def test_wrong_check_digit_hint_gives_the_valid_value(tmp_path: Path) -> None:
    det = """\
id: t.ext.doc
label: DOCTOR
pattern: 'DR\\d{5}'
normalize: digits
validate: luhn
examples:
  match: ["signed by DR12345"]
  no_match: ["bed DR1234"]
"""
    (i,) = issues(make_ext(tmp_path / "e", {"detectors/doc.yaml": det}))
    assert "fails the luhn check" in i["message"] and "'12344'" in i["hint"]


def test_missing_context_is_named(tmp_path: Path) -> None:
    det = GOOD_DET.replace("examples:", "context: [employee]\nrequire_context: true\nexamples:")
    (i,) = issues(make_ext(tmp_path / "e", {"detectors/emp.yaml": det}))
    assert "no context word" in i["message"] and "employee" in i["hint"]


def test_yaml_error_hint_and_no_misleading_cascade(tmp_path: Path) -> None:
    bad = GOOD_DET.replace("label: EMPLOYEE_ID", "label: EMPLOYEE_ID\ndescription: Format: EMP")
    pack = """\
id: t.ext
name: p
version: "1"
rules:
  - id: t.ext.emp
    detector: t.ext.emp
    category: x
    action: tokenise
    min_confidence: 0.5
    reason: r
"""
    got = issues(make_ext(tmp_path / "e", {"detectors/emp.yaml": bad, "packs/p.yaml": pack}))
    assert "Quote string values" in got[0]["hint"]
    assert "failed to load" in got[1]["hint"]


def test_cli_checkdigit_and_scan_show_actions(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli(["ext", "checkdigit", "verhoeff", "358813998690"]) == 0
    assert capsys.readouterr().out.strip() == "358813998697"

    assert cli(["ext", "scan", str(EXAMPLE), "--json", "--text", "CIF4001234568 closed"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["decision"] == "tokenise" and out["model_sees"] == "[CUSTOMER_ID_1] closed"
    assert out["found"][0]["rule"] == "acme.bank.cif"

    assert cli(["ext", "scan", str(EXAMPLE), "--json", "--text", "Project Nandi plan"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["blocked_by"] == "acme.bank.codename" and "model_sees" not in out

    assert cli(["ext", "schema"]) == 0
    assert set(json.loads(capsys.readouterr().out)) == {"detector", "manifest", "pack"}
