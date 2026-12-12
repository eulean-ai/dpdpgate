"""DPDP Gate as a LiteLLM proxy guardrail. Install with the `litellm` extra; see docs/LITELLM.md.

    guardrails:
      - guardrail_name: dpdpgate
        litellm_params:
          guardrail: dpdpgate.integrations.litellm.DpdpGateGuardrail
          mode: [pre_call, post_call]
          default_on: true

Runs inside the LiteLLM process: no second proxy and no network call. Pre-call inspects the
chat messages and tokenises, redacts or blocks per policy. Post-call puts the real values back
into the answer (also when streamed) and writes one hash-only audit event per request.
"""

from __future__ import annotations

import asyncio
import logging
import os
import secrets
import time
import uuid
from collections import OrderedDict
from collections.abc import AsyncGenerator, Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from fastapi import HTTPException

try:
    from litellm.integrations.custom_guardrail import CustomGuardrail
    from litellm.types.utils import (
        ChatCompletionDeltaToolCall,
        Delta,
        Function,
        ModelResponseStream,
        StreamingChoices,
    )
except ImportError as e:  # pragma: no cover - depends on the install
    raise ImportError("the LiteLLM guardrail needs litellm: pip install 'dpdpgate[litellm]'") from e

from ..audit import AuditEvent, AuditSink, Hasher, JsonlSink, now, records
from ..catalog import Catalog, NerOptions, load_catalog
from ..detect.base import DetectionRefused
from ..inspect import Finding, Inspection, Inspector, Visitor
from ..policy import Action, Policy, compile_policy
from ..proxy.protocols import OpenAI, json_escape, restore_visitor
from ..tokens import StreamRestorer, Vault

if TYPE_CHECKING:
    from litellm.caching.dual_cache import DualCache
    from litellm.proxy._types import UserAPIKeyAuth
    from litellm.types.utils import CallTypesLiteral

log = logging.getLogger("dpdpgate.litellm")

# Call types whose request carries OpenAI-format `messages` and whose answer is a ModelResponse.
CHAT_CALL_TYPES = frozenset({"completion", "acompletion"})
# Where the per-request reference lives in LiteLLM's request metadata. It is a random token,
# never a value: the vault itself stays in this process.
REF_KEY = "dpdpgate_ref"
_ENV_PREFIX = "os.environ/"


def _resolve(value: str | None) -> str | None:
    """LiteLLM's `os.environ/NAME` convention for secrets in config.yaml."""
    if value is not None and value.startswith(_ENV_PREFIX):
        return os.environ.get(value[len(_ENV_PREFIX) :])
    return value


def _hook_names(event_hook: object) -> set[str]:
    hooks = event_hook if isinstance(event_hook, list) else [event_hook]
    out: set[str] = set()
    for h in hooks:
        v = getattr(h, "value", h)
        if not isinstance(v, str):
            raise ValueError("dpdpgate guardrail: mode must be pre_call or [pre_call, post_call]")
        out.add(v)
    return out


def block_detail(blocking: Sequence[Finding]) -> dict[str, Any]:
    """Error body for a blocked request. Names rules, types and paths; never a matched value."""
    first = blocking[0].rule
    rules = sorted({f.rule.rule_id for f in blocking})
    others = [r for r in rules if r != first.rule_id]
    msg = (
        f"Blocked by DPDP Gate policy. Rule '{first.rule_id}' (pack '{first.pack_id}') "
        f"found {first.label} in {blocking[0].path}. Why: {first.reason}"
        + (f" Ref: {first.reference}." if first.reference else "")
        + (f" Other blocking rules: {', '.join(others)}." if others else "")
        + " Remove the data or ask your admin to change the policy."
    )
    return {
        "message": msg,
        "type": "policy_violation",
        "blocked": True,
        "rules": [
            {"rule_id": f.rule.rule_id, "pack_id": f.rule.pack_id, "type": f.rule.label}
            for f in blocking
        ],
    }


def walk_model_response(response: object, visit: Visitor) -> None:
    """Every generated text in a LiteLLM ModelResponse (same paths as the OpenAI protocol)."""
    for i, ch in enumerate(getattr(response, "choices", None) or []):
        msg = getattr(ch, "message", None)
        if msg is None:
            continue
        if isinstance(getattr(msg, "content", None), str):
            msg.content = visit(f"choices[{i}].message.content", msg.content)
        for k, tc in enumerate(getattr(msg, "tool_calls", None) or []):
            fn = getattr(tc, "function", None)
            if fn is not None and isinstance(getattr(fn, "arguments", None), str):
                fn.arguments = visit(
                    f"choices[{i}].message.tool_calls[{k}].function.arguments", fn.arguments
                )


class StreamRestore:
    """Restores placeholders across LiteLLM stream chunks (content and tool-call arguments)."""

    def __init__(self, vault: Vault) -> None:
        self._vault = vault
        self._content: dict[int, StreamRestorer] = {}
        self._args: dict[tuple[int, int], StreamRestorer] = {}
        self._last: ModelResponseStream | None = None
        self.raw_text: list[str] = []  # model output before restore, for the response scan

    def _c(self, i: int) -> StreamRestorer:
        r = self._content.get(i)
        if r is None:
            r = self._content[i] = StreamRestorer(self._vault)
        return r

    def _a(self, i: int, k: int) -> StreamRestorer:
        r = self._args.get((i, k))
        if r is None:
            r = self._args[(i, k)] = StreamRestorer(self._vault, json_escape)
        return r

    def on_chunk(self, chunk: ModelResponseStream) -> None:
        self._last = chunk
        for ch in chunk.choices:
            i = ch.index or 0
            delta = ch.delta
            if isinstance(delta.content, str):
                self.raw_text.append(delta.content)
                delta.content = self._c(i).feed(delta.content)
            for tc in delta.tool_calls or []:
                if not isinstance(tc, ChatCompletionDeltaToolCall):
                    continue  # custom (free-text) tool calls: placeholders stay as they are
                fn = tc.function
                if fn is not None and isinstance(fn.arguments, str):
                    self.raw_text.append(fn.arguments)
                    fn.arguments = self._a(i, tc.index or 0).feed(fn.arguments)
            if ch.finish_reason:
                self._flush(i, delta)

    def _flush(self, i: int, delta: Delta) -> None:
        r = self._content.pop(i, None)
        if r is not None and r.pending:
            delta.content = (delta.content or "") + r.flush()
        for ci, k in [key for key in self._args if key[0] == i]:
            ar = self._args.pop((ci, k))
            if not ar.pending:
                continue
            tcs = delta.tool_calls if delta.tool_calls is not None else []
            tc = next(
                (t for t in tcs if isinstance(t, ChatCompletionDeltaToolCall) and t.index == k),
                None,
            )
            if tc is None:
                tc = ChatCompletionDeltaToolCall(index=k, function=Function(arguments=""))
                tcs.append(tc)
            tc.function.arguments = (tc.function.arguments or "") + ar.flush()
            delta.tool_calls = tcs

    def drain(self) -> ModelResponseStream | None:
        """The stream ended without finish_reason: a last chunk with what is still held back."""
        choices: list[StreamingChoices] = []
        for i in sorted({i for i in self._content} | {i for i, _ in self._args}):
            delta = Delta(content=None)
            self._flush(i, delta)
            if delta.content or delta.tool_calls:
                choices.append(StreamingChoices(index=i, delta=delta, finish_reason=None))
        if not choices:
            return None
        last = self._last
        if last is None:
            return ModelResponseStream(choices=choices)
        return ModelResponseStream(
            id=last.id, created=last.created, model=last.model, choices=choices
        )


@dataclass(slots=True)
class _Request:
    request_id: str
    model: str | None
    stream: bool
    t0: float
    inspection: Inspection | None
    gateway_ms: float = 0.0


class _Pending:
    """Requests between pre-call and post-call, by random reference. Bounded, with a TTL."""

    def __init__(self, ttl_s: float, max_items: int, on_drop: Callable[[_Request], None]) -> None:
        self._ttl = ttl_s
        self._max = max_items
        self._on_drop = on_drop
        self._items: OrderedDict[str, tuple[float, _Request]] = OrderedDict()

    def __len__(self) -> int:
        return len(self._items)

    def put(self, req: _Request) -> str:
        self._expire()
        ref = secrets.token_urlsafe(16)
        self._items[ref] = (time.monotonic() + self._ttl, req)
        while len(self._items) > self._max:
            self._on_drop(self._items.popitem(last=False)[1][1])
        return ref

    def take(self, ref: object) -> _Request | None:
        self._expire()
        if not isinstance(ref, str):
            return None
        item = self._items.pop(ref, None)
        return item[1] if item else None

    def _expire(self) -> None:
        t = time.monotonic()
        while self._items:
            ref, (deadline, req) = next(iter(self._items.items()))
            if deadline > t:
                break
            del self._items[ref]
            self._on_drop(req)


class DpdpGateGuardrail(CustomGuardrail):
    """LiteLLM guardrail running DPDP Gate detection in-process.

    litellm_params (all optional): packs, overrides, inspect_response, extension_dirs,
    ner_model_dir, tenant, audit_log_path, audit_hmac_key, vault_ttl_s, max_pending,
    allow_uninspected_call_types. The audit key also comes from DPDPGATE_AUDIT_HMAC_KEY.
    """

    use_native_lifecycle_hooks: ClassVar[bool] = True

    def __init__(
        self,
        packs: list[str] | None = None,
        overrides: Mapping[str, Any] | None = None,
        inspect_response: bool = True,
        extension_dirs: list[str] | None = None,
        ner_model_dir: str | None = None,
        tenant: str = "litellm",
        audit_log_path: str | None = None,
        audit_hmac_key: str | None = None,
        vault_ttl_s: float = 900.0,
        max_pending: int = 10_000,
        allow_uninspected_call_types: bool = False,
        catalog: Catalog | None = None,
        audit_sink: AuditSink | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        hooks = _hook_names(self.event_hook if self.event_hook is not None else "pre_call")
        if "pre_call" not in hooks:
            raise ValueError("dpdpgate guardrail: mode must include pre_call")
        self._post_call = "post_call" in hooks

        if catalog is None:
            ner_dir = _resolve(ner_model_dir) or os.environ.get("DPDPGATE_NER_MODEL_DIR")
            catalog = load_catalog(
                [Path(d) for d in extension_dirs or []],
                NerOptions(Path(ner_dir)) if ner_dir else None,
            )
        self._policy = Policy.model_validate(
            {
                "packs": packs if packs is not None else sorted(catalog.packs),
                "overrides": dict(overrides or {}),
                "inspect_response": inspect_response,
            }
        )
        compiled = compile_policy(self._policy, catalog)
        tokenises = any(
            r.action is Action.TOKENISE for rules in compiled.by_detector.values() for r in rules
        )
        if tokenises and not self._post_call:
            raise ValueError(
                "dpdpgate guardrail: the policy tokenises, so mode must be [pre_call, post_call] "
                "(post_call puts the real values back into the answer)"
            )
        self._inspector = Inspector(compiled)

        key = _resolve(audit_hmac_key) or os.environ.get("DPDPGATE_AUDIT_HMAC_KEY")
        if not key or len(key) < 32:
            raise ValueError(
                "dpdpgate guardrail: set DPDPGATE_AUDIT_HMAC_KEY (at least 32 chars); "
                "it keys the value hashes in audit records"
            )
        self._hasher = Hasher(key.encode())
        path = _resolve(audit_log_path) or os.environ.get("DPDPGATE_AUDIT_LOG_PATH")
        self._sink: AuditSink = audit_sink or JsonlSink(Path(path) if path else None)
        self._tenant = tenant
        self._allow_uninspected = allow_uninspected_call_types
        self._pending = _Pending(
            vault_ttl_s, max_pending, lambda r: self._audit(r, [], error="post_call_not_seen")
        )

    # ------------------------------------------------------------------ helpers

    def _audit(
        self,
        req: _Request,
        response_findings: list[Finding],
        upstream_status: int | None = None,
        error: str | None = None,
    ) -> None:
        insp = req.inspection
        try:
            self._sink.write(
                AuditEvent(
                    ts=now(),
                    request_id=req.request_id,
                    tenant=self._tenant,
                    app=self.guardrail_name or "litellm",
                    protocol="litellm",
                    model=req.model,
                    stream=req.stream,
                    decision=insp.action.value if insp else "error",
                    findings=records(insp.findings if insp else [], self._tenant, self._hasher),
                    response_findings=records(response_findings, self._tenant, self._hasher),
                    upstream_status=upstream_status,
                    gateway_ms=round(req.gateway_ms, 3),
                    total_ms=round((time.perf_counter() - req.t0) * 1000, 3),
                    error=error,
                )
            )
        except Exception:
            log.exception("audit write failed request_id=%s", req.request_id)

    async def _inspect(self, data: dict[str, Any]) -> Inspection:
        if self._inspector.offload:  # ML detectors: keep the event loop free
            return await asyncio.to_thread(self._inspector.inspect, data, OpenAI.walk_request)
        return self._inspector.inspect(data, OpenAI.walk_request)

    async def _scan_response(self, texts: list[str]) -> tuple[list[Finding], str | None]:
        """Audit-only scan of the model's answer."""
        if not self._policy.inspect_response or not texts:
            return [], None
        text = "".join(texts)
        if self._inspector.offload:
            found, skipped = await asyncio.to_thread(self._inspector.scan_lenient, text, "response")
        else:
            found, skipped = self._inspector.scan_lenient(text, "response")
        return found, (f"response_not_scanned_by:{','.join(skipped)}" if skipped else None)

    def _take(self, data: Mapping[str, Any]) -> _Request | None:
        for key in ("metadata", "litellm_metadata"):
            md = data.get(key)
            if isinstance(md, dict) and REF_KEY in md:
                return self._pending.take(md.pop(REF_KEY))
        return None

    # ------------------------------------------------------------------ LiteLLM hooks

    async def async_pre_call_hook(
        self,
        user_api_key_dict: UserAPIKeyAuth,
        cache: DualCache,
        data: dict[str, Any],
        call_type: CallTypesLiteral,
    ) -> Exception | str | dict[str, Any] | None:
        t0 = time.perf_counter()
        call_id = data.get("litellm_call_id")
        req = _Request(
            request_id=call_id if isinstance(call_id, str) else uuid.uuid4().hex,
            model=data.get("model") if isinstance(data.get("model"), str) else None,
            stream=data.get("stream") is True,
            t0=t0,
            inspection=None,
        )
        for key in ("metadata", "litellm_metadata"):  # a client-supplied ref is never trusted
            m = data.get(key)
            if isinstance(m, dict):
                m.pop(REF_KEY, None)
        if call_type not in CHAT_CALL_TYPES:
            if self._allow_uninspected:
                return data
            self._audit(req, [], error=f"uninspected_call_type:{call_type}")
            raise HTTPException(
                status_code=400,
                detail=f"DPDP Gate guardrail does not inspect '{call_type}' requests. "
                "Use /chat/completions, or ask your admin to allow uninspected call types.",
            )
        try:
            insp = await self._inspect(data)
        except DetectionRefused as e:
            self._audit(req, [], error="request_too_large")
            raise HTTPException(status_code=413, detail=str(e)) from None
        req.inspection = insp
        req.gateway_ms = (time.perf_counter() - t0) * 1000
        if insp.blocking:
            self._audit(req, [], error="policy_violation")
            raise HTTPException(status_code=403, detail=block_detail(insp.blocking))
        Inspector.apply(data, OpenAI.walk_request, insp)
        req.gateway_ms = (time.perf_counter() - t0) * 1000
        if not self._post_call:
            self._audit(req, [])
            return data
        md = data.get("metadata")
        if not isinstance(md, dict):
            md = data["metadata"] = {}
        md[REF_KEY] = self._pending.put(req)
        return data

    async def async_post_call_success_hook(
        self,
        data: dict[str, Any],
        user_api_key_dict: UserAPIKeyAuth,
        response: Any,
    ) -> Any:
        req = self._take(data)
        if req is None or req.inspection is None:
            return response
        texts: list[str] = []

        def collect(_p: str, t: str) -> str:
            texts.append(t)
            return t

        walk_model_response(response, collect)
        found, note = await self._scan_response(texts)
        if req.inspection.vault:
            walk_model_response(response, restore_visitor(req.inspection.vault))
        self._audit(req, found, upstream_status=200, error=note)
        return response

    async def async_post_call_failure_hook(
        self,
        request_data: dict[str, Any],
        original_exception: Exception,
        user_api_key_dict: UserAPIKeyAuth,
        traceback_str: str | None = None,
    ) -> HTTPException | None:
        req = self._take(request_data)
        if req is not None:
            status = getattr(original_exception, "status_code", None)
            self._audit(
                req,
                [],
                upstream_status=status if isinstance(status, int) else None,
                error=f"upstream_error:{type(original_exception).__name__}",
            )
        return None

    async def async_post_call_streaming_iterator_hook(
        self,
        user_api_key_dict: UserAPIKeyAuth,
        response: Any,
        request_data: dict[str, Any],
    ) -> AsyncGenerator[ModelResponseStream, None]:
        req = self._take(request_data)
        if req is None or req.inspection is None:
            async for item in response:
                yield item
            return
        tx = StreamRestore(req.inspection.vault)
        error: str | None = None
        try:
            async for item in response:
                if isinstance(item, ModelResponseStream):
                    tx.on_chunk(item)
                yield item
            tail = tx.drain()
            if tail is not None:
                yield tail
        except Exception as e:
            error = f"upstream_stream_error:{type(e).__name__}"
            raise
        finally:
            try:
                found, note = await self._scan_response(tx.raw_text)
            except asyncio.CancelledError:
                self._audit(req, [], upstream_status=200, error=error or "response_scan_cancelled")
                raise
            self._audit(req, found, upstream_status=200, error=error or note)
