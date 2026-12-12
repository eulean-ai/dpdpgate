"""Gateway end to end (in-process ASGI): client -> gateway -> mock upstream."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from dpdpgate import jsonio
from dpdpgate.fakes import Fakes
from tests.conftest import UPSTREAM_KEY, Harness


def openai_body(text: str, stream: bool = False, model: str = "mock") -> dict[str, Any]:
    return {"model": model, "stream": stream, "messages": [{"role": "user", "content": text}]}


def anthropic_body(text: str, stream: bool = False) -> dict[str, Any]:
    return {
        "model": "mock",
        "max_tokens": 100,
        "stream": stream,
        "system": "You are a helpful bank assistant.",
        "messages": [{"role": "user", "content": [{"type": "text", "text": text}]}],
    }


def sse_data(raw: str) -> list[Any]:
    out = []
    for line in raw.splitlines():
        if line.startswith("data: ") and line != "data: [DONE]":
            out.append(jsonio.loads(line[6:]))
    return out


def openai_stream_text(raw: str) -> str:
    return "".join(
        ch["delta"].get("content") or "" for ev in sse_data(raw) for ch in ev.get("choices", [])
    )


def anthropic_stream_text(raw: str) -> str:
    return "".join(
        ev["delta"]["text"] for ev in sse_data(raw) if ev.get("type") == "content_block_delta"
    )


def pii_prompt(f: Fakes) -> tuple[str, dict[str, str]]:
    vals = {
        "aadhaar": f.aadhaar(),
        "pan": f.pan(),
        "mobile": f.mobile(),
        "email": f.email(),
        "upi": f.upi(),
        "card": f.card(),
        "abha": f.abha_number(),
        "abha_address": f.abha_address(),
    }
    text = (
        f"Customer aadhaar {vals['aadhaar']}, PAN {vals['pan']}, mobile {vals['mobile']}, "
        f"email {vals['email']}, UPI {vals['upi']}, card {vals['card']}, "
        f"ABHA {vals['abha']}, health address {vals['abha_address']}. "
        f"Again: aadhaar {vals['aadhaar']}."
    )
    return text, vals


def upstream_text(h: Harness) -> str:
    return jsonio.dumps(h.received[-1]["body"]).decode()


# ---------------------------------------------------------------- passthrough


async def test_clean_prompt_passes_through_unchanged(h: Harness) -> None:
    r = await h.client.post(
        "/v1/chat/completions", json=openai_body("What is DPDP?"), headers=h.headers()
    )
    assert r.status_code == 200
    assert r.json()["choices"][0]["message"]["content"] == "You said: What is DPDP?"
    assert r.headers["x-dpdpgate-decision"] == "allow"
    assert r.headers["x-request-id"] == "req_mock"
    assert h.received[-1]["headers"]["authorization"] == f"Bearer {UPSTREAM_KEY}"
    assert "x-dpdpgate-key" not in h.received[-1]["headers"]


async def test_models_passthrough(h: Harness) -> None:
    r = await h.client.get("/v1/models", headers=h.headers())
    assert r.status_code == 200 and r.json()["data"][0]["id"] == "mock"


# ---------------------------------------------------------------- tokenise + restore


async def test_openai_tokenise_and_restore(h: Harness, fakes: Fakes) -> None:
    text, vals = pii_prompt(fakes)
    r = await h.client.post("/v1/chat/completions", json=openai_body(text), headers=h.headers())
    assert r.status_code == 200
    sent = upstream_text(h)
    for v in vals.values():
        assert v not in sent, "raw personal data reached the upstream model"
    assert "[AADHAAR_1]" in sent and sent.count("[AADHAAR_1]") == 2  # consistent per request
    assert "[REDACTED:CARD]" in sent  # card policy is redact, not tokenise
    answer = r.json()["choices"][0]["message"]["content"]
    for k, v in vals.items():
        if k != "card":
            assert v in answer
    assert "[REDACTED:CARD]" in answer and vals["card"] not in answer
    assert r.headers["x-dpdpgate-decision"] == "redact"


async def test_openai_streaming_restore(h: Harness, fakes: Fakes) -> None:
    text, vals = pii_prompt(fakes)
    r = await h.client.post(
        "/v1/chat/completions", json=openai_body(text, stream=True), headers=h.headers()
    )
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/event-stream")
    assert r.text.rstrip().endswith("data: [DONE]")
    out = openai_stream_text(r.text)
    assert out == "You said: " + text.replace(vals["card"], "[REDACTED:CARD]")
    for v in vals.values():
        assert v not in upstream_text(h)


async def test_openai_tool_call_arguments_restored(h: Harness, fakes: Fakes) -> None:
    a = fakes.aadhaar()
    for stream in (False, True):
        r = await h.client.post(
            "/v1/chat/completions",
            json=openai_body(f"aadhaar {a}", stream, "mock-tool"),
            headers=h.headers(),
        )
        if stream:
            args = "".join(
                tc["function"].get("arguments", "")
                for ev in sse_data(r.text)
                for ch in ev["choices"]
                for tc in ch["delta"].get("tool_calls", [])
            )
        else:
            args = r.json()["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
        assert jsonio.loads(args) == {"note": f"You said: aadhaar {a}"}
        assert a not in upstream_text(h)


async def test_anthropic_tokenise_and_restore(h: Harness, fakes: Fakes) -> None:
    text, vals = pii_prompt(fakes)
    r = await h.client.post("/v1/messages", json=anthropic_body(text), headers=h.headers())
    assert r.status_code == 200
    for v in vals.values():
        assert v not in upstream_text(h)
    assert vals["aadhaar"] in r.json()["content"][0]["text"]


async def test_anthropic_streaming_restore(h: Harness, fakes: Fakes) -> None:
    text, vals = pii_prompt(fakes)
    r = await h.client.post(
        "/v1/messages", json=anthropic_body(text, stream=True), headers=h.headers()
    )
    assert r.status_code == 200
    out = anthropic_stream_text(r.text)
    assert out == "You said: " + text.replace(vals["card"], "[REDACTED:CARD]")
    assert "event: message_stop" in r.text


async def test_anthropic_tool_result_and_system_inspected(h: Harness, fakes: Fakes) -> None:
    pan, a = fakes.pan(), fakes.aadhaar()
    body = {
        "model": "mock",
        "max_tokens": 10,
        "system": [{"type": "text", "text": f"Customer PAN {pan}"}],
        "messages": [
            {"role": "user", "content": "look up"},
            {
                "role": "assistant",
                "content": [
                    {"type": "tool_use", "id": "t1", "name": "kyc", "input": {"q": {"id": a}}}
                ],
            },
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": "t1", "content": f"aadhaar {a}"}
                ],
            },
        ],
    }
    r = await h.client.post("/v1/messages", json=body, headers=h.headers())
    assert r.status_code == 200
    sent = upstream_text(h)
    assert pan not in sent and a not in sent
    assert h.received[-1]["body"]["messages"][1]["content"][0]["input"] == {
        "q": {"id": "[AADHAAR_1]"}
    }


# ---------------------------------------------------------------- block


async def test_block_names_rule_and_reason_openai(h: Harness) -> None:
    secret = "sk-proj-" + "Ab1" * 12
    r = await h.client.post(
        "/v1/chat/completions", json=openai_body(f"debug with {secret}"), headers=h.headers()
    )
    assert r.status_code == 403
    err = r.json()["error"]
    assert "secrets.api_key" in err["message"] and "credential" in err["message"]
    assert "messages[0].content" in err["message"]
    assert secret not in r.text  # never echo the sensitive value
    assert r.json()["dpdpgate"]["rules"][0]["rule_id"] == "secrets.api_key"
    assert h.received == []  # nothing sent upstream


async def test_block_anthropic_shape(h: Harness) -> None:
    r = await h.client.post(
        "/v1/messages", json=anthropic_body("key AKIAABCDEFGHIJKLMNOP"), headers=h.headers()
    )
    assert r.status_code == 403
    assert r.json()["type"] == "error" and r.json()["error"]["type"] == "permission_error"


async def test_policy_override_blocks_aadhaar(
    harness_factory: Callable[..., Any], fakes: Fakes
) -> None:
    pol = {"strict": {"packs": ["dpdp"], "overrides": {"dpdp.aadhaar": {"action": "block"}}}}
    async for h in harness_factory(pol):
        r = await h.client.post(
            "/v1/chat/completions",
            json=openai_body(f"aadhaar {fakes.aadhaar()}"),
            headers=h.headers("strict"),
        )
        assert r.status_code == 403 and "dpdp.aadhaar" in r.json()["error"]["message"]


async def test_flag_only_policy_forwards_raw(
    harness_factory: Callable[..., Any], fakes: Fakes
) -> None:
    g = fakes.gstin()
    async for h in harness_factory():
        r = await h.client.post(
            "/v1/chat/completions", json=openai_body(f"GSTIN {g}"), headers=h.headers()
        )
        assert r.status_code == 200 and r.headers["x-dpdpgate-decision"] == "flag"
        assert g in upstream_text(h)
        assert h.sink.events[-1].findings[0].rule_id == "dpdp.gstin"


# ---------------------------------------------------------------- audit


async def test_audit_has_no_raw_pii(h: Harness, fakes: Fakes) -> None:
    text, vals = pii_prompt(fakes)
    await h.client.post("/v1/chat/completions", json=openai_body(text), headers=h.headers())
    await h.client.post("/v1/messages", json=anthropic_body(text, stream=True), headers=h.headers())
    assert len(h.sink.events) == 2
    for ev in h.sink.events:
        dumped = ev.model_dump_json()
        for v in vals.values():
            assert v not in dumped and v.replace(" ", "") not in dumped
        rules = {f.rule_id for f in ev.findings}
        assert {
            "dpdp.aadhaar",
            "dpdp.pan",
            "dpdp.mobile",
            "dpdp.email",
            "dpdp.upi",
            "dpdp.payment_card",
        } <= rules
        assert ev.tenant == "acme" and ev.gateway_ms > 0
    aad = [f for f in h.sink.events[0].findings if f.rule_id == "dpdp.aadhaar"]
    assert aad[0].masked == "XXXXXXXX" + vals["aadhaar"].replace(" ", "")[-4:]
    assert aad[0].value_hmac == aad[1].value_hmac  # same value correlates


async def test_audit_records_pii_generated_by_model(h: Harness, fakes: Fakes) -> None:
    # Mock echoes input; with a flag-only GSTIN the model "generates" it in its output.
    g = fakes.gstin()
    await h.client.post("/v1/chat/completions", json=openai_body(f"GSTIN {g}"), headers=h.headers())
    assert [f.rule_id for f in h.sink.events[-1].response_findings] == ["dpdp.gstin"]


# ---------------------------------------------------------------- auth, limits, key modes


async def test_auth_required(h: Harness) -> None:
    r = await h.client.post("/v1/chat/completions", json=openai_body("hi"))
    assert r.status_code == 401
    r = await h.client.post(
        "/v1/chat/completions", json=openai_body("hi"), headers={"x-dpdpgate-key": "dpg_wrong"}
    )
    assert r.status_code == 401


async def test_stored_key_mode(h: Harness) -> None:
    # Client sends only the gateway key, as its normal bearer token (SDK-friendly).
    r = await h.client.post(
        "/v1/chat/completions",
        json=openai_body("hi"),
        headers={"authorization": f"Bearer {h.keys['stored']}"},
    )
    assert r.status_code == 200
    assert h.received[-1]["headers"]["authorization"] == f"Bearer {UPSTREAM_KEY}"
    r = await h.client.post(
        "/v1/messages", json=anthropic_body("hi"), headers={"x-api-key": h.keys["stored"]}
    )
    assert r.status_code == 200
    assert h.received[-1]["headers"]["x-api-key"] == UPSTREAM_KEY


async def test_passthrough_app_rejects_gateway_key_as_provider_key(h: Harness) -> None:
    r = await h.client.post(
        "/v1/chat/completions",
        json=openai_body("hi"),
        headers={"authorization": f"Bearer {h.keys['default']}"},
    )
    assert r.status_code == 400
    assert h.received == []


async def test_body_size_limit(harness_factory: Callable[..., Any]) -> None:
    async for h in harness_factory(max_body_bytes=1000):
        r = await h.client.post(
            "/v1/chat/completions", json=openai_body("x" * 2000), headers=h.headers()
        )
        assert r.status_code == 413
        assert h.received == []


async def test_rate_limit(h: Harness) -> None:
    codes = [
        (
            await h.client.post(
                "/v1/chat/completions", json=openai_body("hi"), headers=h.headers("limited")
            )
        ).status_code
        for _ in range(5)
    ]
    assert codes[:3] == [200, 200, 200] and codes[3:] == [429, 429]


async def test_invalid_json(h: Harness) -> None:
    r = await h.client.post("/v1/chat/completions", content=b"{nope", headers=h.headers())
    assert r.status_code == 400


async def test_non_object_body(h: Harness) -> None:
    r = await h.client.post("/v1/chat/completions", content=b"[1]", headers=h.headers())
    assert r.status_code == 400


async def test_upstream_error_passed_through(h: Harness) -> None:
    for stream in (False, True):
        r = await h.client.post(
            "/v1/chat/completions",
            json=openai_body("hi", stream, "mock-error"),
            headers=h.headers(),
        )
        assert r.status_code == 429
        assert r.json()["error"]["type"] == "rate_limit_exceeded"
    assert h.sink.events[-1].upstream_status == 429


async def test_upstream_timeout_is_504(harness_factory: Callable[..., Any]) -> None:
    async for h in harness_factory(upstream_read_timeout_s=0.2):
        r = await h.client.post(
            "/v1/chat/completions", json=openai_body("hi", model="mock-slow"), headers=h.headers()
        )
        assert r.status_code == 504
        assert h.sink.events[-1].error == "api_error"


async def test_upstream_dies_mid_stream_is_audited(h: Harness) -> None:
    r = await h.client.post(
        "/v1/chat/completions", json=openai_body("hi", True, "mock-drop"), headers=h.headers()
    )
    assert r.status_code == 200  # headers were already sent
    assert openai_stream_text(r.text) == "partial"
    assert (h.sink.events[-1].error or "").startswith("upstream_stream_error")
