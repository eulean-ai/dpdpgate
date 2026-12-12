"""`dpdpgate scan-logs`: find personal data that already went to LLMs, in exported logs.

Reads JSONL/NDJSON, JSON, text/log and CSV files (optionally gzipped), runs the same detectors
and packs as the gateway on every string, and writes a report of counts and locations.

Matched values never leave this module: the report holds rule ids, labels, counts and
locations only. Distinct values are counted with an HMAC whose random key lives only for the
run, and the hashes themselves are never written.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import hmac
import html
import io
import json
import re
import secrets
import sys
import zlib
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any, Protocol

from .inspect import Finding, Inspector
from .policy import EffectiveRule

# One record (a line, a CSV row or a .json file) above this is scanned as plain text in pieces,
# so regex detection still sees every character while memory stays bounded.
MAX_RECORD_CHARS = 16 * 1024 * 1024
OVERLAP_CHARS = 256  # carried between pieces so values on a piece boundary are still found
MAX_LOCATIONS = 5  # example locations kept per category/label

JSONL = {".jsonl", ".ndjson"}
JSON = {".json"}
TEXT = {".txt", ".log"}
CSV = {".csv"}

# Keys that, as the outermost such ancestor, mark text sent to the model or returned by it.
# Covers OpenAI (messages/choices, input/output), Anthropic (messages, system, content), Gemini
# (contents/candidates) and tracing exports such as Langfuse (input/output) and Helicone
# (request/response bodies). Anything else is reported as "unknown".
PROMPT_KEYS = {
    "messages", "prompt", "prompts", "input", "inputs", "request", "request_body", "requestbody",
    "system", "contents", "instructions", "query", "question",
}  # fmt: skip
RESPONSE_KEYS = {
    "choices", "completion", "completions", "output", "outputs", "response", "responses",
    "response_body", "responsebody", "generations", "candidates", "answer",
}  # fmt: skip
PROMPT_ROLES = {"user", "system", "developer", "tool", "function"}
RESPONSE_ROLES = {"assistant", "model"}
ROLES = ("prompt", "response", "unknown")

_SAFE_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]{0,63}")
_PLAIN_KEY = re.compile(r"[a-z_]{1,40}")  # ordinary field names: not worth scanning
_NORMALISE = re.compile(r"[\s\-]+")


def _role_of_key(key: str) -> str | None:
    k = key.lower()
    if k in PROMPT_KEYS:
        return "prompt"
    if k in RESPONSE_KEYS:
        return "response"
    return None


@dataclass(slots=True)
class _Row:
    """Findings of one (category, label) pair."""

    category: str
    label: str
    rules: set[str] = field(default_factory=set)
    occurrences: int = 0
    records: int = 0
    by_role: dict[str, int] = field(default_factory=lambda: dict.fromkeys(ROLES, 0))
    hashes: set[bytes] = field(default_factory=set)
    locations: list[str] = field(default_factory=list)


@dataclass(slots=True)
class _FileStats:
    records: int = 0
    records_with_findings: int = 0
    findings: int = 0


class _Counting(io.RawIOBase):
    """Counts bytes read (after gzip), for the summary and --max-bytes."""

    def __init__(self, inner: io.BufferedIOBase) -> None:
        self._inner = inner
        self.n = 0

    def readable(self) -> bool:
        return True

    def readinto(self, b: Any) -> int:
        n = self._inner.readinto(b)
        self.n += n or 0
        return int(n or 0)

    def close(self) -> None:
        self._inner.close()
        super().close()


class _Stop(Exception):
    """--max-bytes reached."""


class _Lines(Protocol):
    def readline(self, size: int = -1, /) -> str: ...


class _Prefixed:
    """Text already read, followed by the rest of the stream, line by line."""

    def __init__(self, prefix: str, rest: _Lines) -> None:
        self._head: io.StringIO | None = io.StringIO(prefix)
        self._rest = rest

    def readline(self, size: int = -1, /) -> str:
        if self._head is None:
            return self._rest.readline(size)
        s = self._head.readline(size)
        if s.endswith(("\n", "\r")) or (size > 0 and len(s) >= size):
            return s
        self._head = None  # prefix used up: finish its last line from the stream
        return s + self._rest.readline(size - len(s) if size > 0 else -1)


class LogScan:
    def __init__(self, inspector: Inspector, max_bytes: int | None = None) -> None:
        self._insp = inspector
        self._key = secrets.token_bytes(32)  # per run, never stored: hashes are not reversible
        self.max_bytes = max_bytes
        self.rows: dict[tuple[str, str], _Row] = {}
        self.rules: dict[str, EffectiveRule] = {}  # by rule id, for the legal section
        self.files: dict[str, _FileStats] = {}
        self.records = 0
        self.records_with_findings = 0
        self.bytes_done = 0  # bytes of finished files
        self.truncated = False
        self.skipped_files = 0
        self.notes: dict[str, int] = {
            "invalid_json_lines_scanned_as_text": 0,
            "json_files_scanned_by_line": 0,
            "oversize_records_scanned_as_text": 0,
            "csv_files_with_unparsed_rows_rest_scanned_as_text": 0,
            "strings_over_name_detection_limit": 0,
        }
        self.errors: list[dict[str, str]] = []
        self._safe_keys: dict[str, str] = {}
        self._counter: _Counting | None = None
        # current record
        self._rec: list[tuple[Finding, str, str]] = []

    # -- inputs ---------------------------------------------------------------------------

    def run(self, paths: list[Path]) -> None:
        try:
            for p in paths:
                if p.is_dir():
                    for f in sorted(x for x in p.rglob("*") if x.is_file()):
                        if _kind(f) is None:
                            self.skipped_files += 1
                        else:
                            self.scan_file(f)
                else:
                    self.scan_file(p)
        except _Stop:
            self.truncated = True

    @property
    def bytes_scanned(self) -> int:
        return self.bytes_done + (self._counter.n if self._counter else 0)

    def scan_file(self, path: Path) -> None:
        kind = _kind(path) or "text"  # a file named explicitly is read as text if unknown
        name = str(path)
        self.files.setdefault(name, _FileStats())
        try:
            raw: io.BufferedIOBase = (
                gzip.GzipFile(path, "rb") if path.suffix == ".gz" else open(path, "rb")  # noqa: SIM115
            )
            self._counter = _Counting(raw)
            with io.TextIOWrapper(
                io.BufferedReader(self._counter), encoding="utf-8", errors="replace", newline=""
            ) as f:
                if kind == "jsonl":
                    self._jsonl(f, name)
                elif kind == "json":
                    self._json(f, name)
                elif kind == "csv":
                    self._csv(f, name)
                else:
                    self._text(f, name, 0)
        except _Stop:
            raise
        except (OSError, EOFError, UnicodeError, zlib.error) as e:
            # Messages of these errors name the file, never its content.
            self.errors.append({"file": name, "error": type(e).__name__})
        finally:
            if self._counter is not None:
                self.bytes_done += self._counter.n
                self._counter = None

    def _lines(self, f: _Lines, start: int = 0) -> Iterator[tuple[int, str, bool]]:
        """(line number, text, complete). An incomplete line is the first piece of a long one."""
        n = start
        while True:
            line = f.readline(MAX_RECORD_CHARS)
            if not line:
                return
            n += 1
            done = line.endswith(("\n", "\r")) or len(line) < MAX_RECORD_CHARS
            yield n, line.rstrip("\r\n"), done

    def _long_line(self, f: _Lines, first: str, name: str, line: int) -> None:
        """Scan a record too long to hold in memory: as text, in overlapping pieces."""
        self.notes["oversize_records_scanned_as_text"] += 1
        self._begin()
        carry, piece = "", first
        while True:
            text = carry + piece
            for fd in self._insp_scan(text, "$"):
                if fd.end > len(carry):  # fully inside carry: already counted
                    self._rec.append((fd, "unknown", f"{name}:{line} $"))
            carry = text[-OVERLAP_CHARS:]
            if piece.endswith(("\n", "\r")):
                break
            piece = f.readline(MAX_RECORD_CHARS)
            if not piece:
                break
        self._end(name)

    def _jsonl(self, f: _Lines, name: str) -> None:
        for n, line, done in self._lines(f):
            if not done:
                self._long_line(f, line, name, n)
                continue
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except (ValueError, RecursionError):  # not JSON, or nested too deep
                self.notes["invalid_json_lines_scanned_as_text"] += 1
                obj = line
            self._begin()
            self._walk(obj, f"{name}:{n}")
            self._end(name)

    def _json(self, f: IO[str], name: str) -> None:
        data = f.read(MAX_RECORD_CHARS + 1)
        if len(data) > MAX_RECORD_CHARS:
            self.notes["json_files_scanned_by_line"] += 1
            self._text(_Prefixed(data, f), name, 0)
            return
        try:
            obj = json.loads(data)
        except (ValueError, RecursionError):  # not JSON, or nested too deep
            # Often JSONL saved as .json. Lines that are not JSON are scanned as text.
            self.notes["json_files_scanned_by_line"] += 1
            self._jsonl(io.StringIO(data), name)
            return
        if isinstance(obj, list):  # one record per element
            for i, item in enumerate(obj):
                self._begin()
                self._walk(item, name, f"$[{i}]")
                self._end(name)
        else:
            self._begin()
            self._walk(obj, name)
            self._end(name)

    def _text(self, f: _Lines, name: str, start: int) -> None:
        for n, line, done in self._lines(f, start):
            if not done:
                self._long_line(f, line, name, n)
            elif line.strip():
                self._begin()
                self._string(line, f"{name}:{n}", "$")
                self._end(name)

    def _csv(self, f: IO[str], name: str) -> None:
        csv.field_size_limit(MAX_RECORD_CHARS)
        reader = csv.reader(f)
        # The first row is usually a header: its cells name columns in paths and say whether a
        # column is a prompt or a response. It is scanned like any row, in case it is data.
        cols: list[tuple[str, str]] = []
        try:
            for row in reader:
                if not cols:
                    cols = [
                        (self._safe_key(h.strip()), _role_of_key(h.strip()) or "unknown")
                        for h in row
                    ]
                self._begin()
                for i, cell in enumerate(row):
                    col, role = cols[i] if i < len(cols) else ("*", "unknown")
                    path = f"$[{i}]" if col == "*" else f"$.{col}"
                    self._string(cell, f"{name}:{reader.line_num}", path, role)
                self._end(name)
        except csv.Error:
            # A malformed or oversize row: keep going, line by line as text.
            self.notes["csv_files_with_unparsed_rows_rest_scanned_as_text"] += 1
            self._text(f, name, reader.line_num)

    # -- scanning -------------------------------------------------------------------------

    def _check_budget(self) -> None:
        if self.max_bytes is not None and self.bytes_scanned > self.max_bytes:
            raise _Stop

    def _begin(self) -> None:
        self._check_budget()
        self._rec = []

    def _end(self, name: str) -> None:
        fs = self.files[name]
        fs.records += 1
        self.records += 1
        if self._rec:
            fs.records_with_findings += 1
            fs.findings += len(self._rec)
            self.records_with_findings += 1
            seen: set[tuple[str, str]] = set()
            for fd, role, loc in self._rec:
                key = (fd.rule.category, fd.rule.label)
                row = self.rows.get(key)
                if row is None:
                    row = self.rows[key] = _Row(*key)
                row.rules.add(fd.rule.rule_id)
                self.rules[fd.rule.rule_id] = fd.rule
                row.occurrences += 1
                row.by_role[role] += 1
                row.hashes.add(self._hash(fd.rule.label, fd.value))
                if key not in seen:
                    row.records += 1
                    seen.add(key)
                    if len(row.locations) < MAX_LOCATIONS:
                        row.locations.append(loc)
        self._rec = []

    def _hash(self, label: str, value: str) -> bytes:
        norm = _NORMALISE.sub("", value).casefold()
        return hmac.new(self._key, f"{label}\x00{norm}".encode(), hashlib.sha256).digest()[:16]

    def _insp_scan(self, text: str, path: str) -> list[Finding]:
        found, skipped = self._insp.scan_lenient(text, path)
        if skipped:
            self.notes["strings_over_name_detection_limit"] += 1
        return found

    def _string(self, text: str, where: str, path: str, role: str = "unknown") -> None:
        for fd in self._insp_scan(text, path):
            self._rec.append((fd, role, f"{where} {path}"))

    def _safe_key(self, key: str) -> str:
        """A key as shown in a JSON path. Keys can themselves be personal data (a dict keyed by
        phone number): anything that is not a plain field name, or holds a finding, shows as *."""
        if _PLAIN_KEY.fullmatch(key):
            return key
        got = self._safe_keys.get(key)
        if got is None:
            got = "*"
            if _SAFE_KEY.fullmatch(key) and not self._insp_scan(key, "$"):
                got = key
                if len(self._safe_keys) < 10_000:  # only keys with no finding are cached
                    self._safe_keys[key] = key
        return got

    def _walk(self, obj: object, where: str, root: str = "$") -> None:
        """Scan every string (and unusual key) in a JSON value. Iterative: no recursion limit."""
        stack: list[tuple[object, str, str | None]] = [(obj, root, None)]
        while stack:
            o, path, role = stack.pop()
            if isinstance(o, str):
                s = o.strip()
                if s[:1] in ("{", "[") and len(s) > 1:  # JSON stored as a string (common)
                    try:
                        inner = json.loads(s)
                    except (ValueError, RecursionError):  # not JSON, or nested too deep
                        inner = None
                    if isinstance(inner, dict | list):
                        stack.append((inner, path, role))
                        continue
                self._string(o, where, path, role or "unknown")
            elif isinstance(o, dict):
                if role is None:  # a bare message, e.g. one chat turn per line
                    r = o.get("role")
                    if isinstance(r, str):
                        role = (
                            "prompt"
                            if r in PROMPT_ROLES
                            else "response"
                            if r in RESPONSE_ROLES
                            else None
                        )
                items = list(o.items())
                for k, v in reversed(items):
                    k = str(k)
                    if not _PLAIN_KEY.fullmatch(k):
                        self._string(k, where, f"{path}.<key>", role or "unknown")
                    child = f"{path}.{self._safe_key(k)}"
                    # The outermost marker wins: tool "input" inside a response stays a response.
                    stack.append((v, child, role or _role_of_key(k)))
            elif isinstance(o, list):
                for i in range(len(o) - 1, -1, -1):
                    stack.append((o[i], f"{path}[{i}]", role))

    # -- report ---------------------------------------------------------------------------

    def report(self, packs: list[str], pack_info: dict[str, Any]) -> dict[str, Any]:
        rows = sorted(self.rows.values(), key=lambda r: (-r.occurrences, r.category, r.label))
        found_rules = sorted(self.rules.values(), key=lambda r: (r.pack_id, r.rule_id))
        legal: list[dict[str, Any]] = []
        for pid in dict.fromkeys(r.pack_id for r in found_rules):
            info = pack_info.get(pid)
            legal.append(
                {
                    "pack": pid,
                    "name": getattr(info, "name", pid),
                    "version": getattr(info, "version", ""),
                    "description": " ".join(str(getattr(info, "description", "")).split()),
                    "rules": [
                        {
                            "rule": r.rule_id,
                            "label": r.label,
                            "category": r.category,
                            "action": r.action.value,
                            "reason": r.reason,
                            "reference": r.reference,
                        }
                        for r in found_rules
                        if r.pack_id == pid
                    ],
                }
            )
        top = sorted(self.files.items(), key=lambda kv: (-kv[1].findings, kv[0]))
        from . import __version__

        return {
            "tool": "dpdpgate scan-logs",
            "version": __version__,
            "generated_at": datetime.now(UTC).replace(microsecond=0).isoformat(),
            "packs": packs,
            "summary": {
                "files": len(self.files),
                "files_skipped_unsupported": self.skipped_files,
                "records": self.records,
                "bytes_scanned": self.bytes_scanned,
                "records_with_findings": self.records_with_findings,
                "records_with_findings_pct": round(
                    100 * self.records_with_findings / self.records, 2
                )
                if self.records
                else 0.0,
                "findings": sum(r.occurrences for r in rows),
                "by_role": {k: sum(r.by_role[k] for r in rows) for k in ROLES},
                "truncated_at_max_bytes": self.truncated,
                "max_bytes": self.max_bytes,
            },
            "findings": [
                {
                    "category": r.category,
                    "label": r.label,
                    "rules": sorted(r.rules),
                    "occurrences": r.occurrences,
                    "distinct": len(r.hashes),
                    "records": r.records,
                    "by_role": dict(r.by_role),
                    "example_locations": r.locations,
                }
                for r in rows
            ],
            "top_files": [
                {
                    "file": k,
                    "records": v.records,
                    "records_with_findings": v.records_with_findings,
                    "findings": v.findings,
                }
                for k, v in top[:10]
                if v.findings
            ],
            "what_this_means": legal,
            "notes": dict(self.notes),
            "errors": self.errors,
        }


def _kind(path: Path) -> str | None:
    suffixes = [s.lower() for s in path.suffixes]
    if suffixes and suffixes[-1] == ".gz":
        suffixes.pop()
    ext = suffixes[-1] if suffixes else ""
    if ext in JSONL:
        return "jsonl"
    if ext in JSON:
        return "json"
    if ext in CSV:
        return "csv"
    if ext in TEXT:
        return "text"
    return None


# -- rendering (markdown and html share one outline) ---------------------------------------

Block = tuple[str, Any]


def _size(n: int) -> str:
    v = float(n)
    for unit in ("bytes", "KB", "MB", "GB"):
        if v < 1000 or unit == "GB":
            return f"{v:.0f} {unit}" if unit == "bytes" else f"{v:.1f} {unit}"
        v /= 1000
    return f"{n} bytes"  # pragma: no cover


def _outline(rep: dict[str, Any]) -> list[Block]:
    s = rep["summary"]
    roles = s["by_role"]
    out: list[Block] = [
        ("h1", "DPDP Gate log scan report"),
        (
            "p",
            f"Generated {rep['generated_at']} by {rep['tool']} {rep['version']} with packs: "
            f"{', '.join(rep['packs'])}. This report holds counts and locations only, never the "
            "values found. Distinct counts are approximate: values are compared by keyed hash "
            "and the key is discarded after the run.",
        ),
        ("h2", "Summary"),
        (
            "table",
            (
                ["", ""],
                [
                    ["Files scanned", f"{s['files']:,}"],
                    ["Records (lines, rows, JSON items)", f"{s['records']:,}"],
                    ["Data scanned", _size(s["bytes_scanned"])],
                    [
                        "Records with findings",
                        f"{s['records_with_findings']:,} ({s['records_with_findings_pct']}%)",
                    ],
                    ["Findings", f"{s['findings']:,}"],
                    [
                        "In prompts / responses / unknown",
                        f"{roles['prompt']:,} / {roles['response']:,} / {roles['unknown']:,}",
                    ],
                ],
            ),
        ),
    ]
    if s["truncated_at_max_bytes"]:
        out.append(
            ("p", f"Stopped early at --max-bytes {s['max_bytes']:,}: later data was not scanned.")
        )
    out.append(("h2", "What was found"))
    if rep["findings"]:
        out.append(
            (
                "table",
                (
                    [
                        *("Category", "Label", "Rules", "Occurrences", "Distinct", "Records"),
                        *("Prompt", "Response", "Unknown"),
                    ],
                    [
                        [f["category"], f["label"], ", ".join(f["rules"])]
                        + [f"{f[k]:,}" for k in ("occurrences", "distinct", "records")]
                        + [f"{f['by_role'][k]:,}" for k in ROLES]
                        for f in rep["findings"]
                    ],
                ),
            )
        )
        out.append(("h2", "Where (first locations per type)"))
        out.append(
            (
                "ul",
                [f"{f['label']}: " + "; ".join(f["example_locations"]) for f in rep["findings"]],
            )
        )
    else:
        out.append(("p", "No personal data or secrets found by the selected packs."))
    if rep["top_files"]:
        out.append(("h2", "Top files"))
        out.append(
            (
                "table",
                (
                    ["File", "Records", "Records with findings", "Findings"],
                    [
                        [
                            t["file"],
                            f"{t['records']:,}",
                            f"{t['records_with_findings']:,}",
                            f"{t['findings']:,}",
                        ]
                        for t in rep["top_files"]
                    ],
                ),
            )
        )
    if rep["what_this_means"]:
        out.append(("h2", "What this means under the DPDP Act"))
        out.append(
            (
                "p",
                "What the rule packs say about each type found, in their own words. It is not "
                "legal advice; see docs/DPDP.md for the Act's duties and the official texts.",
            )
        )
        for p in rep["what_this_means"]:
            out.append(("h3", f"{p['name']} (pack {p['pack']} {p['version']})"))
            if p["description"]:
                out.append(("p", p["description"]))
            out.append(
                (
                    "ul",
                    [
                        f"{r['label']} ({r['rule']}, {r['category']}): {r['reason']}"
                        + (f" Reference: {r['reference']}." if r["reference"] else "")
                        + f" Gateway default: {r['action']}."
                        for r in p["rules"]
                    ],
                )
            )
    blocked = sorted(
        r["rule"] for p in rep["what_this_means"] for r in p["rules"] if r["action"] == "block"
    )
    steps = [
        "Route LLM traffic through DPDP Gate, so future prompts carry placeholders instead of "
        "these values and every decision is audited without the data itself.",
        "These logs hold the values found. Decide how long you need them; purge, restrict or "
        "redact the files and stores listed above.",
        "Ask your model provider and any logging or tracing tool what they kept from these "
        "requests, and for how long.",
    ]
    if blocked:
        steps.append(
            f"Values matched by rules your packs block ({', '.join(blocked)}) were sent anyway: "
            "treat them as exposed (for credentials: rotate them)."
        )
    out += [("h2", "Next steps"), ("ol", steps)]
    notes = [f"{k.replace('_', ' ')}: {v:,}" for k, v in rep["notes"].items() if v]
    if s["files_skipped_unsupported"]:
        notes.append(
            f"files skipped in folders (not .jsonl, .ndjson, .json, .txt, .log, .csv, or .gz of "
            f"these): {s['files_skipped_unsupported']:,}"
        )
    notes += [f"could not read {e['file']}: {e['error']}" for e in rep["errors"]]
    if notes:
        out += [("h2", "Notes"), ("ul", notes)]
    return out


def _md_cell(s: str) -> str:
    return s.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def render_md(rep: dict[str, Any]) -> str:
    lines: list[str] = []
    for kind, body in _outline(rep):
        if kind in ("h1", "h2", "h3"):
            lines += ["#" * int(kind[1]) + " " + body, ""]
        elif kind == "p":
            lines += [body, ""]
        elif kind in ("ul", "ol"):
            lines += [f"{'-' if kind == 'ul' else f'{i}.'} {x}" for i, x in enumerate(body, 1)]
            lines.append("")
        elif kind == "table":
            head, rows = body
            lines.append("| " + " | ".join(_md_cell(h) for h in head) + " |")
            lines.append("|" + "|".join("---" for _ in head) + "|")
            lines += ["| " + " | ".join(_md_cell(c) for c in r) + " |" for r in rows]
            lines.append("")
    return "\n".join(lines)


def render_html(rep: dict[str, Any]) -> str:
    e = html.escape
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8"><title>DPDP Gate log scan report</title>',
        "<style>body{font:15px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;"
        "padding:0 1rem}table{border-collapse:collapse}td,th{border:1px solid #ccc;"
        "padding:.25rem .5rem;text-align:left}</style></head><body>",
    ]
    for kind, body in _outline(rep):
        if kind in ("h1", "h2", "h3", "p"):
            parts.append(f"<{kind}>{e(body)}</{kind}>")
        elif kind in ("ul", "ol"):
            parts.append(f"<{kind}>" + "".join(f"<li>{e(x)}</li>" for x in body) + f"</{kind}>")
        elif kind == "table":
            head, rows = body
            parts.append("<table><tr>" + "".join(f"<th>{e(h)}</th>" for h in head) + "</tr>")
            parts += ["<tr>" + "".join(f"<td>{e(c)}</td>" for c in r) + "</tr>" for r in rows]
            parts.append("</table>")
    parts.append("</body></html>")
    return "\n".join(parts) + "\n"


def render(rep: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(rep, indent=2, ensure_ascii=False) + "\n"
    return render_html(rep) if fmt == "html" else render_md(rep)


# -- CLI ------------------------------------------------------------------------------------


def cmd_scan_logs(a: argparse.Namespace) -> int:
    from .ext.cli import _load
    from .ext.loader import ExtensionError
    from .policy import Policy, compile_policy

    missing = [str(p) for p in a.paths if not p.exists()]
    if missing:
        print(f"not found: {', '.join(missing)}", file=sys.stderr)
        return 2
    try:
        cat = _load(a.ext or [])
        packs = [x for p in a.pack or [] for x in p.split(",") if x] or list(cat.packs)
        insp = Inspector(compile_policy(Policy(packs=packs), cat))
    except (ExtensionError, ValueError, RuntimeError) as e:
        print(e, file=sys.stderr)
        return 1
    scan = LogScan(insp, a.max_bytes)
    scan.run(a.paths)
    rep = scan.report(packs, dict(cat.packs))
    text = render(rep, a.format)
    if a.out:
        a.out.write_text(text, encoding="utf-8")
        s = rep["summary"]
        print(
            f"{s['records']:,} records, {s['records_with_findings']:,} with findings "
            f"({s['records_with_findings_pct']}%). Report: {a.out}",
            file=sys.stderr,
        )
    else:
        sys.stdout.write(text)
    if rep["errors"]:
        return 1
    if a.fail_on_findings and rep["summary"]["findings"]:
        return 3
    return 0


def add_parser(sub: Any) -> None:
    p = sub.add_parser(
        "scan-logs",
        help="report personal data already sent to LLMs, from exported logs (counts only)",
    )
    p.add_argument("paths", type=Path, nargs="+", help="log files or folders (recursive)")
    p.add_argument("--pack", action="append", help="pack to use, repeatable (default: all loaded)")
    p.add_argument("--ext", type=Path, action="append", help="extension folder, repeatable")
    p.add_argument("--format", choices=["md", "json", "html"], default="md")
    p.add_argument("--out", type=Path, help="write the report here (default: stdout)")
    p.add_argument(
        "--max-bytes", type=int, help="stop after scanning about this many (uncompressed) bytes"
    )
    p.add_argument(
        "--fail-on-findings", action="store_true", help="exit 3 if anything is found (for CI)"
    )
    p.set_defaults(fn=cmd_scan_logs)
