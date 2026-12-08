"""Audit trail. Every decision is recorded WITHOUT raw personal data.

Values are stored as (a) keyed HMAC-SHA256, scoped per tenant, so the same Aadhaar can be
correlated across events inside one tenant but cannot be brute-forced from the log (the
Aadhaar space is only ~10^11, so a plain hash would be reversible), and (b) a masked form
(last 4 characters, as UIDAI masked Aadhaar does).
"""

from __future__ import annotations

import hashlib
import hmac
import sys
import threading
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Protocol

from pydantic import BaseModel

from .inspect import Finding


class FindingRecord(BaseModel):
    rule_id: str
    pack_id: str
    detector: str
    category: str
    action: str
    confidence: float
    path: str
    value_hmac: str
    masked: str


class AuditEvent(BaseModel):
    ts: datetime
    request_id: str
    tenant: str
    app: str
    protocol: str
    model: str | None
    stream: bool
    decision: str  # strictest action applied to the request
    findings: list[FindingRecord]
    response_findings: list[FindingRecord]
    upstream_status: int | None
    gateway_ms: float  # time added by the gateway before the upstream call
    total_ms: float
    error: str | None = None


def mask(value: str) -> str:
    if "@" in value:
        user, _, domain = value.partition("@")
        return f"{user[:1]}***@{domain}"
    compact = "".join(ch for ch in value if ch.isalnum())
    if len(compact) <= 4:
        return "*" * len(compact)
    return "X" * (len(compact) - 4) + compact[-4:]


class Hasher:
    def __init__(self, key: bytes) -> None:
        self._key = key

    def __call__(self, tenant: str, value: str) -> str:
        norm = "".join(ch for ch in value if not ch.isspace() and ch != "-").upper()
        msg = f"{tenant}\x00{norm}".encode()
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()[:32]


def records(findings: Iterable[Finding], tenant: str, hasher: Hasher) -> list[FindingRecord]:
    return [
        FindingRecord(
            rule_id=f.rule.rule_id,
            pack_id=f.rule.pack_id,
            detector=f.rule.detector,
            category=f.rule.category,
            action=f.action.value,
            confidence=round(f.confidence, 3),
            path=f.path,
            value_hmac=hasher(tenant, f.value),
            masked=mask(f.value),
        )
        for f in findings
    ]


def now() -> datetime:
    return datetime.now(UTC)


class AuditSink(Protocol):
    def write(self, event: AuditEvent) -> None: ...


class JsonlSink:
    """Append-only JSONL. M2 replaces this with a Postgres sink behind the same interface."""

    def __init__(self, path: Path | None) -> None:
        self._lock = threading.Lock()
        self._fh: IO[str] = path.open("a", encoding="utf-8") if path else sys.stdout

    def write(self, event: AuditEvent) -> None:
        line = event.model_dump_json() + "\n"
        with self._lock:
            self._fh.write(line)
            self._fh.flush()


class MemorySink:
    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    def write(self, event: AuditEvent) -> None:
        self.events.append(event)
