"""FastAPI gateway: OpenAI-compatible and Anthropic-native endpoints, plus a dry-run inspect API."""

from __future__ import annotations

import asyncio
import logging
import secrets
import time
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import Response, StreamingResponse

from . import __version__, jsonio
from .audit import AuditEvent, AuditSink, Hasher, JsonlSink, mask, now, records
from .config import (
    GATEWAY_KEY_PREFIX,
    Admission,
    AppRuntime,
    Registry,
    Settings,
    UpstreamConfig,
)
from .detect.base import DetectionRefused
from .inspect import Finding, Inspection, Inspector
from .proxy.protocols import Anthropic, OpenAI, restore_visitor
from .proxy.sse import SSEDecoder
from .proxy.upstream import UpstreamClient, UpstreamError, UpstreamResponse
from .ratelimit import RateLimiter

log = logging.getLogger("dpdpgate")

# Request headers forwarded upstream. All others (cookies, x-forwarded-*, our key) are dropped.
_FWD_REQ = (
    "anthropic-version",
    "anthropic-beta",
    "openai-organization",
    "openai-project",
    "openai-beta",
)
_FWD_RESP_PREFIX = (
    "x-request-id",
    "request-id",
    "openai-",
    "anthropic-",
    "x-ratelimit-",
    "retry-after",
)

Proto = type[OpenAI] | type[Anthropic]


class GatewayError(Exception):
    def __init__(
        self,
        status: int,
        kind: str,
        message: str,
        extra: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ):
        self.status, self.kind, self.message, self.extra = status, kind, message, extra or {}
        self.headers = headers or {}


TENANT_DISABLED_MESSAGE = "This organisation is disabled."
QUOTA_MESSAGE = "Monthly request limit reached for this plan. Upgrade or contact us."
INSPECT_PROTOCOL = "inspect"  # audit protocol of POST /v1/dpdpgate/inspect


def _inspect_walk(body: object, visit: Callable[[str, str], str]) -> None:
    """Walker for the inspect API body {"text": "..."}: one text at path 'text'."""
    if isinstance(body, dict) and isinstance(body.get("text"), str):
        body["text"] = visit("text", body["text"])


def _error_body(proto: Proto, err: GatewayError, request_id: str) -> bytes:
    meta = {"request_id": request_id, **err.extra}
    if proto is Anthropic:
        body: dict[str, Any] = {
            "type": "error",
            "error": {"type": err.kind, "message": err.message},
            "dpdpgate": meta,
        }
    else:
        body = {
            "error": {"message": err.message, "type": err.kind, "code": err.kind, "param": None},
            "dpdpgate": meta,
        }
    return jsonio.dumps(body)


def _block_error(proto: Proto, blocking: list[Finding]) -> GatewayError:
    first = blocking[0]
    rules = sorted({f.rule.rule_id for f in blocking})
    msg = (
        f"Blocked by DPDP Gate policy. Rule '{first.rule.rule_id}' (pack '{first.rule.pack_id}') "
        f"found {first.rule.label} in {first.path}. Why: {first.rule.reason}"
        + (f" Ref: {first.rule.reference}." if first.rule.reference else "")
        + (
            f" Other blocking rules: {', '.join(r for r in rules if r != first.rule.rule_id)}."
            if len(rules) > 1
            else ""
        )
        + " Remove the data or ask your admin to change the policy."
    )
    kind = "permission_error" if proto is Anthropic else "policy_violation"
    return GatewayError(
        403,
        kind,
        msg,
        {
            "blocked": True,
            "rules": [
                {
                    "rule_id": f.rule.rule_id,
                    "pack_id": f.rule.pack_id,
                    "type": f.rule.label,
                    "path": f.path,
                }
                for f in blocking
            ],
        },
    )


@dataclass(slots=True)
class Ctx:
    request_id: str
    t0: float
    proto: Proto
    app: AppRuntime | None = None
    model: str | None = None
    stream: bool = False
    inspection: Inspection | None = None
    gateway_ms: float = 0.0
    upstream_status: int | None = None
    protocol: str | None = None  # audit protocol when not proto.name (the inspect API)


def create_app(
    settings: Settings,
    registry: Registry | None = None,
    *,
    audit_sink: AuditSink | None = None,
) -> FastAPI:
    reg: Registry
    sink: AuditSink
    if registry is None and settings.database_url is not None:
        from .store import open_postgres  # needs the postgres extra

        reg, pg_sink = open_postgres(settings)
        if audit_sink is not None:
            pg_sink.close()
        sink = audit_sink or pg_sink
    else:
        reg = registry or Registry.from_settings(settings)
        sink = audit_sink or JsonlSink(settings.audit_log_path)
    if settings.audit_hmac_key is not None:
        hmac_key = settings.audit_hmac_key.get_secret_value().encode()
    else:  # quickstart only (Settings enforces): audit hashes are stable only until restart
        hmac_key = secrets.token_bytes(32)
    hasher = Hasher(hmac_key)
    limiter = RateLimiter(settings.rate_limit_rpm)
    upstream_client = UpstreamClient(
        settings.upstream_connect_timeout_s,
        settings.upstream_read_timeout_s,
        f"dpdpgate/{__version__}",
    )

    async def call_upstream(
        method: str, url: str, headers: dict[str, str], body: bytes | None = None
    ) -> UpstreamResponse:
        try:
            return await upstream_client.request(method, url, headers, body)
        except UpstreamError as e:
            if e.kind == "timeout":
                raise GatewayError(504, "api_error", "Upstream timed out.") from None
            raise GatewayError(502, "api_error", f"Upstream unreachable ({e.kind}).") from None

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        await upstream_client.start()
        try:
            yield
        finally:
            await upstream_client.close()
            # Postgres mode: stop polling, flush queued audit events (in a thread: it may wait)
            close = getattr(sink, "close", None)
            if close is not None:
                await asyncio.to_thread(close)
            await asyncio.to_thread(reg.close)

    app = FastAPI(
        title="DPDP Gate", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None
    )

    # ------------------------------------------------------------------ helpers

    def gateway_key(request: Request) -> tuple[str, bool]:
        """Returns (key, client_auth_is_gateway_key)."""
        key = request.headers.get("x-dpdpgate-key")
        via_auth = False
        if not key:
            bearer = request.headers.get("authorization", "")
            cand = bearer[7:].strip() if bearer.lower().startswith("bearer ") else ""
            cand = cand or request.headers.get("x-api-key", "")
            if cand.startswith(GATEWAY_KEY_PREFIX):
                key, via_auth = cand, True
        if not key:
            raise GatewayError(
                401, "authentication_error", "Missing DPDP Gate key (x-dpdpgate-key header)."
            )
        return key, via_auth

    async def authenticate(request: Request) -> tuple[AppRuntime, bool]:
        """Returns (app, client_auth_is_gateway_key). In Postgres mode an unknown key triggers one
        immediate reload, so a key created a moment ago works on its first request instead of
        after the next poll."""
        key, via_auth = gateway_key(request)
        rt = reg.lookup(key)
        if rt is None and await reg.reload_soon(1.5):
            rt = reg.lookup(key)
        if rt is None:
            raise GatewayError(401, "authentication_error", "Invalid DPDP Gate key.")
        return rt, via_auth

    def admit(rt: AppRuntime, *, quota: bool = True) -> None:
        """Tenant checks (Postgres mode). Rejected requests are neither audited nor counted."""
        state = reg.admit(rt)
        if state is Admission.TENANT_DISABLED:
            raise GatewayError(403, "permission_error", TENANT_DISABLED_MESSAGE)
        if quota and state is Admission.QUOTA_EXCEEDED:
            raise GatewayError(
                429, "rate_limit_error", QUOTA_MESSAGE, headers={"x-dpdpgate-quota": "exceeded"}
            )

    async def read_body(request: Request) -> bytes:
        limit = settings.max_body_bytes
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > limit:
            raise GatewayError(413, "request_too_large", f"Request body exceeds {limit} bytes.")
        buf = bytearray()
        async for chunk in request.stream():
            buf += chunk
            if len(buf) > limit:
                raise GatewayError(413, "request_too_large", f"Request body exceeds {limit} bytes.")
        return bytes(buf)

    def upstream_headers(
        request: Request, rt: AppRuntime, up: UpstreamConfig, proto: Proto, via_auth: bool
    ) -> dict[str, str]:
        h = {k: v for k in _FWD_REQ if (v := request.headers.get(k)) is not None}
        h["content-type"] = "application/json"
        if up.key_mode != "passthrough":
            key = reg.upstream_key(up)
            if proto is Anthropic:
                h["x-api-key"] = key
            else:
                h["authorization"] = f"Bearer {key}"
        else:
            if via_auth:
                raise GatewayError(
                    400,
                    "invalid_request_error",
                    "This app forwards your provider key: send the DPDP Gate key in x-dpdpgate-key "
                    "and your provider key in the usual auth header.",
                )
            for k in ("authorization", "x-api-key", "api-key"):
                if (v := request.headers.get(k)) is not None:
                    h[k] = v
        return h

    def resp_headers(upstream: UpstreamResponse | None, ctx: Ctx) -> dict[str, str]:
        h: dict[str, str] = {}
        if upstream is not None:
            for k, v in upstream.headers.items():
                if k.lower().startswith(_FWD_RESP_PREFIX):
                    h[k] = v
        h["x-dpdpgate-request-id"] = ctx.request_id
        if ctx.inspection is not None:
            h["x-dpdpgate-decision"] = ctx.inspection.action.value
            h["x-dpdpgate-findings"] = str(len(ctx.inspection.findings))
        h["x-dpdpgate-gateway-ms"] = f"{ctx.gateway_ms:.2f}"
        return h

    def audit(ctx: Ctx, response_findings: list[Finding], error: str | None = None) -> None:
        if ctx.app is None:
            return  # unauthenticated: nothing tenant-scoped to record
        tenant = ctx.app.cfg.tenant
        insp = ctx.inspection
        try:
            sink.write(
                AuditEvent(
                    ts=now(),
                    request_id=ctx.request_id,
                    tenant=tenant,
                    app=ctx.app.cfg.id,
                    protocol=ctx.protocol or ctx.proto.name,
                    model=ctx.model,
                    stream=ctx.stream,
                    decision=insp.action.value if insp else "error",
                    findings=records(insp.findings if insp else [], tenant, hasher),
                    response_findings=records(response_findings, tenant, hasher),
                    upstream_status=ctx.upstream_status,
                    gateway_ms=round(ctx.gateway_ms, 3),
                    total_ms=round((time.perf_counter() - ctx.t0) * 1000, 3),
                    error=error,
                )
            )
        except Exception:
            # Audit failure must be loud. M2: fail-closed option per tenant.
            log.exception("audit write failed request_id=%s", ctx.request_id)

    async def scan_response(rt: AppRuntime, texts: list[str]) -> tuple[list[Finding], str | None]:
        """Audit-only scan of the model's answer (already on its way to the client)."""
        if not rt.cfg.policy.inspect_response or not texts:
            return [], None
        text = "".join(texts)
        if rt.inspector.offload:
            found, skipped = await asyncio.to_thread(rt.inspector.scan_lenient, text, "response")
        else:
            found, skipped = rt.inspector.scan_lenient(text, "response")
        return found, (f"response_not_scanned_by:{','.join(skipped)}" if skipped else None)

    # ------------------------------------------------------------------ core handler

    async def handle(request: Request, proto: Proto, path: str) -> Response:
        ctx = Ctx(request_id=uuid.uuid4().hex, t0=time.perf_counter(), proto=proto)
        try:
            rt, via_auth = await authenticate(request)
            admit(rt)
            ctx.app = rt
            if not limiter.allow(rt.cfg.id, rt.cfg.rate_limit_rpm):
                raise GatewayError(
                    429, "rate_limit_error", "DPDP Gate rate limit exceeded for this app."
                )
            raw = await read_body(request)
            try:
                body = jsonio.loads(raw)
            except jsonio.JSONDecodeError:
                raise GatewayError(
                    400, "invalid_request_error", "Body is not valid JSON."
                ) from None
            if not isinstance(body, dict):
                raise GatewayError(400, "invalid_request_error", "Body must be a JSON object.")
            ctx.model = body.get("model") if isinstance(body.get("model"), str) else None
            ctx.stream = body.get("stream") is True

            try:
                if rt.inspector.offload:  # ML detectors: keep the event loop free
                    insp = await asyncio.to_thread(rt.inspector.inspect, body, proto.walk_request)
                else:
                    insp = rt.inspector.inspect(body, proto.walk_request)
            except DetectionRefused as e:
                raise GatewayError(413, "request_too_large", str(e)) from None
            ctx.inspection = insp
            if insp.blocking:
                ctx.gateway_ms = (time.perf_counter() - ctx.t0) * 1000
                raise _block_error(proto, insp.blocking)
            Inspector.apply(body, proto.walk_request, insp)

            up = rt.cfg.upstreams.get(proto.name)  # type: ignore[call-overload]
            if up is None:
                raise GatewayError(
                    400,
                    "invalid_request_error",
                    f"No {proto.name} upstream configured for this app.",
                )
            headers = upstream_headers(request, rt, up, proto, via_auth)
            payload = jsonio.dumps(body)
            ctx.gateway_ms = (time.perf_counter() - ctx.t0) * 1000
            upstream = await call_upstream("POST", up.base_url + path, headers, payload)
            ctx.upstream_status = upstream.status
        except GatewayError as e:
            audit(ctx, [], error=e.kind)
            return Response(
                _error_body(proto, e, ctx.request_id),
                status_code=e.status,
                media_type="application/json",
                headers={**resp_headers(None, ctx), **e.headers},
            )

        is_sse = upstream.headers.get("content-type", "").startswith("text/event-stream")
        if ctx.stream and upstream.status == 200 and is_sse:
            return StreamingResponse(
                stream_body(upstream, rt, insp, ctx, proto),
                status_code=200,
                media_type="text/event-stream",
                headers={
                    **resp_headers(upstream, ctx),
                    "cache-control": "no-cache",
                    "x-accel-buffering": "no",
                },
            )

        try:
            content = await upstream.read()
        except UpstreamError as e:
            audit(ctx, [], error=f"upstream_read_error:{e.kind}")
            err = GatewayError(502, "api_error", f"Upstream response failed ({e.kind}).")
            return Response(
                _error_body(proto, err, ctx.request_id),
                status_code=502,
                media_type="application/json",
                headers=resp_headers(None, ctx),
            )
        resp_findings: list[Finding] = []
        resp_note: str | None = None
        if upstream.status == 200 and upstream.headers.get("content-type", "").startswith(
            "application/json"
        ):
            try:
                out = jsonio.loads(content)
            except jsonio.JSONDecodeError:
                out = None
            if out is not None:
                texts: list[str] = []

                def collect(_p: str, t: str) -> str:
                    texts.append(t)
                    return t

                proto.walk_response(out, collect)
                resp_findings, resp_note = await scan_response(rt, texts)
                if insp.vault:
                    proto.walk_response(out, restore_visitor(insp.vault))
                    content = jsonio.dumps(out)
        audit(ctx, resp_findings, error=resp_note)
        return Response(
            content,
            status_code=upstream.status,
            media_type=upstream.headers.get("content-type", "application/json"),
            headers=resp_headers(upstream, ctx),
        )

    async def stream_body(
        upstream: UpstreamResponse, rt: AppRuntime, insp: Inspection, ctx: Ctx, proto: Proto
    ) -> AsyncIterator[bytes]:
        tx = proto.Stream(insp.vault)
        error: str | None = None
        dec = SSEDecoder()
        try:
            async for chunk in upstream.iter_text():
                out = b"".join(o.encode() for ev in dec.feed(chunk) for o in tx.on_event(ev))
                if out:
                    yield out
            tail = [o for ev in dec.close() for o in tx.on_event(ev)] + tx.finish()
            if tail:
                yield b"".join(o.encode() for o in tail)
        except UpstreamError as e:
            # Headers already sent: the client sees a truncated stream; the audit records why.
            error = f"upstream_stream_error:{e.kind}"
        finally:
            upstream.close()
            try:
                found, note = await scan_response(rt, tx.raw_text)
            except asyncio.CancelledError:  # client went away mid-scan: still audit the request
                audit(ctx, [], error=error or "response_scan_cancelled")
                raise
            audit(ctx, found, error=error or note)

    # ------------------------------------------------------------------ routes

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request) -> Response:
        return await handle(request, OpenAI, "/chat/completions")

    @app.post("/v1/messages")
    async def messages(request: Request) -> Response:
        return await handle(request, Anthropic, "/v1/messages")

    @app.get("/v1/models")
    async def models(request: Request) -> Response:
        ctx = Ctx(request_id=uuid.uuid4().hex, t0=time.perf_counter(), proto=OpenAI)
        try:
            rt, via_auth = await authenticate(request)
            admit(rt, quota=False)  # listing models is not a request to the model: no quota
            up = rt.cfg.upstreams.get("openai")
            if up is None:
                raise GatewayError(
                    400, "invalid_request_error", "No openai upstream configured for this app."
                )
            headers = upstream_headers(request, rt, up, OpenAI, via_auth)
            headers.pop("content-type", None)
            r = await call_upstream("GET", up.base_url + "/models", headers)
            content = await r.read()
        except GatewayError as e:
            return Response(
                _error_body(OpenAI, e, ctx.request_id),
                status_code=e.status,
                media_type="application/json",
                headers=e.headers,
            )
        except UpstreamError as e:
            err = GatewayError(502, "api_error", f"Upstream response failed ({e.kind}).")
            return Response(
                _error_body(OpenAI, err, ctx.request_id),
                status_code=502,
                media_type="application/json",
            )
        return Response(
            content,
            status_code=r.status,
            media_type=r.headers.get("content-type"),
            headers=resp_headers(r, ctx),
        )

    @app.post("/v1/dpdpgate/inspect")
    async def inspect_text(request: Request) -> Response:
        """Dry run: the app's policy on {"text": ...}, no upstream call. Always 200 on success,
        including a block decision. 'redacted' is the text the model would receive."""
        ctx = Ctx(
            request_id=uuid.uuid4().hex,
            t0=time.perf_counter(),
            proto=OpenAI,
            protocol=INSPECT_PROTOCOL,
        )
        try:
            rt, _ = await authenticate(request)
            admit(rt)
            ctx.app = rt
            if not limiter.allow(rt.cfg.id, rt.cfg.rate_limit_rpm):
                raise GatewayError(
                    429, "rate_limit_error", "DPDP Gate rate limit exceeded for this app."
                )
            raw = await read_body(request)
            try:
                body = jsonio.loads(raw)
            except jsonio.JSONDecodeError:
                raise GatewayError(
                    400, "invalid_request_error", "Body is not valid JSON."
                ) from None
            if not isinstance(body, dict) or not isinstance(body.get("text"), str):
                raise GatewayError(
                    400, "invalid_request_error", 'Body must be {"text": "..."} with a string.'
                )
            body = {"text": body["text"]}
            try:
                if rt.inspector.offload:
                    insp = await asyncio.to_thread(rt.inspector.inspect, body, _inspect_walk)
                else:
                    insp = rt.inspector.inspect(body, _inspect_walk)
            except DetectionRefused as e:
                raise GatewayError(413, "request_too_large", str(e)) from None
            ctx.inspection = insp
            Inspector.apply(body, _inspect_walk, insp)  # same rewrite the proxy routes send
            ctx.gateway_ms = (time.perf_counter() - ctx.t0) * 1000
        except GatewayError as e:
            audit(ctx, [], error=e.kind)
            return Response(
                _error_body(OpenAI, e, ctx.request_id),
                status_code=e.status,
                media_type="application/json",
                headers={**resp_headers(None, ctx), **e.headers},
            )
        audit(ctx, [])
        out = {
            "request_id": ctx.request_id,
            "decision": insp.action.value,
            "redacted": body["text"],
            "findings": [
                {
                    "rule_id": f.rule.rule_id,
                    "category": f.rule.category,
                    "action": f.action.value,
                    "confidence": round(f.confidence, 3),
                    "masked": mask(f.value),
                    "start": f.start,
                    "end": f.end,
                }
                for f in sorted(insp.findings, key=lambda f: f.start)
            ],
        }
        return Response(
            jsonio.dumps(out),
            status_code=200,
            media_type="application/json",
            headers=resp_headers(None, ctx),
        )

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    return app


def main_app() -> FastAPI:
    """Uvicorn factory: `uvicorn dpdpgate.app:main_app --factory`."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    return create_app(Settings())
