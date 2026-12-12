"""DPDP Gate as a LiteLLM guardrail: hooks called the way the LiteLLM proxy calls them."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from typing import Any

import pytest

pytest.importorskip("litellm")

from fastapi import HTTPException
from litellm.proxy._types import UserAPIKeyAuth
from litellm.types.utils import (
    ChatCompletionDeltaToolCall,
    Delta,
    Function,
    ModelResponse,
    ModelResponseStream,
    StreamingChoices,
)

from dpdpgate.audit import MemorySink
from dpdpgate.fakes import Fakes
from dpdpgate.integrations.litellm import REF_KEY, DpdpGateGuardrail

from .conftest import CATALOG

KEY = "k" * 40
AUTH = UserAPIKeyAuth()


def guard(sink: MemorySink | None = None, **kw: Any) -> DpdpGateGuardrail:
    kw.setdefault("event_hook", ["pre_call", "post_call"])
    return DpdpGateGuardrail(
        guardrail_name="dpdpgate",
        default_on=True,
        audit_hmac_key=KEY,
        audit_sink=sink if sink is not None else MemorySink(),
        catalog=CATALOG,
        **kw,
    )


def request(text: str, **extra: Any) -> dict[str, Any]:
    return {
        "model": "gpt-test",
        "litellm_call_id": "call-1",
        "messages": [
            {"role": "system", "content": "You are a bank assistant."},
            {"role": "user", "content": text},
        ],
        **extra,
    }


async def pre(g: DpdpGateGuardrail, data: dict[str, Any], call_type: str = "acompletion") -> Any:
    return await g.async_pre_call_hook(AUTH, None, data, call_type)  # type: ignore[arg-type]


def answer(content: str, args: str | None = None) -> ModelResponse:
    msg: dict[str, Any] = {"role": "assistant", "content": content}
    if args is not None:
        msg["tool_calls"] = [
            {"id": "t1", "type": "function", "function": {"name": "kyc", "arguments": args}}
        ]
    return ModelResponse(choices=[{"index": 0, "finish_reason": "stop", "message": msg}])


def chunk(
    content: str | None = None, args: str | None = None, finish: str | None = None
) -> ModelResponseStream:
    tcs = None
    if args is not None:
        tcs = [ChatCompletionDeltaToolCall(index=0, function=Function(arguments=args))]
    return ModelResponseStream(
        id="c1",
        model="gpt-test",
        choices=[
            StreamingChoices(
                index=0, delta=Delta(content=content, tool_calls=tcs), finish_reason=finish
            )
        ],
    )


async def stream_of(chunks: list[ModelResponseStream]) -> AsyncIterator[ModelResponseStream]:
    for c in chunks:
        yield c


async def run_stream(
    g: DpdpGateGuardrail, data: dict[str, Any], chunks: list[ModelResponseStream]
) -> tuple[str, str]:
    content, args = "", ""
    async for c in g.async_post_call_streaming_iterator_hook(AUTH, stream_of(chunks), data):
        for ch in c.choices:
            content += ch.delta.content or ""
            for tc in ch.delta.tool_calls or []:
                args += tc.function.arguments or ""
    return content, args


async def test_pre_call_tokenises_aadhaar_and_pan(fakes: Fakes) -> None:
    a, p = fakes.aadhaar(), fakes.pan()
    g = guard()
    data = await pre(g, request(f"Aadhaar {a}, PAN {p}. Verify KYC."))
    sent = data["messages"][1]["content"]
    assert a not in sent and p not in sent
    assert "[AADHAAR_1]" in sent and "[PAN_1]" in sent
    ref = data["metadata"][REF_KEY]
    assert isinstance(ref, str) and len(ref) >= 20 and a not in ref


async def test_post_call_restores_answer_and_tool_args(fakes: Fakes) -> None:
    a, p = fakes.aadhaar(), fakes.pan()
    sink = MemorySink()
    g = guard(sink)
    data = await pre(g, request(f"Aadhaar {a}, PAN {p}."))
    resp = answer("Checked [AADHAAR_1] and [PAN_1].", '{"pan": "[PAN_1]"}')
    out = await g.async_post_call_success_hook(data, AUTH, resp)
    msg = out.choices[0].message
    assert msg.content == f"Checked {a} and {p}."
    assert msg.tool_calls[0].function.arguments == f'{{"pan": "{p}"}}'
    (ev,) = sink.events
    assert ev.decision == "tokenise" and ev.upstream_status == 200 and ev.request_id == "call-1"
    assert {f.rule_id for f in ev.findings} == {"dpdp.aadhaar", "dpdp.pan"}
    dump = ev.model_dump_json()
    assert a not in dump and a.replace(" ", "") not in dump and p not in dump


async def test_vault_is_single_use(fakes: Fakes) -> None:
    a = fakes.aadhaar()
    g = guard()
    data = await pre(g, request(f"Aadhaar {a}"))
    await g.async_post_call_success_hook(
        dict(data, metadata=dict(data["metadata"])), AUTH, answer("")
    )
    out = await g.async_post_call_success_hook(data, AUTH, answer("[AADHAAR_1]"))
    assert out.choices[0].message.content == "[AADHAAR_1]"


async def test_client_supplied_ref_is_not_trusted(fakes: Fakes) -> None:
    a = fakes.aadhaar()
    g = guard()
    victim = await pre(g, request(f"Aadhaar {a}"))
    stolen = victim["metadata"][REF_KEY]
    attacker = await pre(g, request("hello", metadata={REF_KEY: stolen}))
    assert attacker["metadata"][REF_KEY] != stolen
    out = await g.async_post_call_success_hook(attacker, AUTH, answer("[AADHAAR_1]"))
    assert out.choices[0].message.content == "[AADHAAR_1]"


async def test_stream_restores_placeholders_split_across_chunks(fakes: Fakes) -> None:
    a, p = fakes.aadhaar(), fakes.pan()
    sink = MemorySink()
    g = guard(sink)
    data = await pre(g, request(f"Aadhaar {a}, PAN {p}.", stream=True))
    chunks = [
        chunk("Aadhaar [AAD"),
        chunk("HAAR_"),
        chunk("1] and [PA"),
        chunk(None, args='{"pan": "[PAN'),
        chunk(None, args='_1]"}'),
        chunk("N_1", finish=None),
        chunk("]", finish="stop"),
    ]
    content, args = await run_stream(g, data, chunks)
    assert content == f"Aadhaar {a} and {p}"
    assert args == f'{{"pan": "{p}"}}'
    (ev,) = sink.events
    assert ev.stream and ev.decision == "tokenise" and ev.error is None


async def test_stream_without_finish_reason_flushes_held_text(fakes: Fakes) -> None:
    a = fakes.aadhaar()
    g = guard()
    data = await pre(g, request(f"Aadhaar {a}", stream=True))
    content, _ = await run_stream(g, data, [chunk("ok [AADHAAR_1"), chunk("] [AAD")])
    assert content == f"ok {a} [AAD"


async def test_block_raises_403_without_the_value(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    secret = "sk-proj-" + "Ab1" * 12  # fake key shape the secrets pack blocks
    sink = MemorySink()
    g = guard(sink)
    data = request(f"use key {secret}")
    with pytest.raises(HTTPException) as ei:
        await pre(g, data)
    err = ei.value
    assert err.status_code == 403
    assert err.detail["blocked"] is True
    assert err.detail["rules"][0]["rule_id"] == "secrets.api_key"
    assert secret not in str(err.detail) and secret not in repr(err)
    assert REF_KEY not in data.get("metadata", {})
    (ev,) = sink.events
    assert ev.decision == "block" and ev.error == "policy_violation"
    assert secret not in ev.model_dump_json()
    assert secret not in caplog.text


async def test_no_raw_value_in_logs(caplog: pytest.LogCaptureFixture, fakes: Fakes) -> None:
    caplog.set_level(logging.DEBUG)
    a, p = fakes.aadhaar(), fakes.pan()
    g = guard()
    data = await pre(g, request(f"Aadhaar {a}, PAN {p}.", stream=True))
    await run_stream(g, data, [chunk("[AADHAAR_1] [PAN_1]", finish="stop")])
    data = await pre(g, request(f"Aadhaar {a}, PAN {p}."))
    await g.async_post_call_success_hook(data, AUTH, answer("[AADHAAR_1] [PAN_1]"))
    for v in (a, a.replace(" ", ""), p):
        assert v not in caplog.text


async def test_uninspected_call_type_fails_closed(fakes: Fakes) -> None:
    a = fakes.aadhaar()
    data = {"model": "emb", "input": f"Aadhaar {a}"}
    with pytest.raises(HTTPException) as ei:
        await pre(guard(), dict(data), call_type="aembedding")
    assert ei.value.status_code == 400 and a not in str(ei.value.detail)
    out = await pre(guard(allow_uninspected_call_types=True), dict(data), call_type="aembedding")
    assert out["input"] == f"Aadhaar {a}"  # explicitly allowed through, unchanged


async def test_upstream_failure_is_audited_and_vault_dropped(fakes: Fakes) -> None:
    sink = MemorySink()
    g = guard(sink)
    data = await pre(g, request(f"Aadhaar {fakes.aadhaar()}"))
    await g.async_post_call_failure_hook(data, RuntimeError("upstream down"), AUTH)
    (ev,) = sink.events
    assert ev.error == "upstream_error:RuntimeError"
    assert len(g._pending) == 0


async def test_unanswered_requests_expire(fakes: Fakes) -> None:
    sink = MemorySink()
    g = guard(sink, vault_ttl_s=0.0)
    await pre(g, request(f"Aadhaar {fakes.aadhaar()}"))
    await pre(g, request("hello"))  # the next request expires the first
    assert [e.error for e in sink.events] == ["post_call_not_seen"]


async def test_pending_is_bounded(fakes: Fakes) -> None:
    sink = MemorySink()
    g = guard(sink, max_pending=2)
    for _ in range(3):
        await pre(g, request(f"Aadhaar {fakes.aadhaar()}"))
    assert len(g._pending) == 2
    assert [e.error for e in sink.events] == ["post_call_not_seen"]


def test_tokenising_policy_needs_post_call() -> None:
    with pytest.raises(ValueError, match="post_call"):
        guard(event_hook="pre_call")
    guard(event_hook="pre_call", packs=["secrets"])  # block/redact only: pre_call is enough


def test_audit_key_required(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DPDPGATE_AUDIT_HMAC_KEY", raising=False)
    with pytest.raises(ValueError, match="DPDPGATE_AUDIT_HMAC_KEY"):
        DpdpGateGuardrail(event_hook=["pre_call", "post_call"], catalog=CATALOG)
    monkeypatch.setenv("DPDPGATE_AUDIT_HMAC_KEY", KEY)
    DpdpGateGuardrail(
        event_hook=["pre_call", "post_call"], catalog=CATALOG, audit_sink=MemorySink()
    )
