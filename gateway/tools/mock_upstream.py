"""Mock LLM upstream speaking OpenAI chat completions and Anthropic messages.

Echoes the last user text back ("You said: ...") so placeholder restoration is observable,
streams in tiny chunks (default 3 chars) to split placeholders across chunks, and records
every request body it received so tests can assert raw PII never reached the provider.
Model "mock-tool" answers with a tool call whose arguments embed the user text.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from collections.abc import AsyncIterator
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import Response, StreamingResponse


def _dumps(obj: Any) -> bytes:
    return json.dumps(obj).encode()


def _last_user_text(messages: list[dict[str, Any]]) -> str:
    for m in reversed(messages):
        if m.get("role") == "user":
            c = m.get("content")
            if isinstance(c, str):
                return c
            if isinstance(c, list):
                return " ".join(p.get("text", "") for p in c if isinstance(p, dict))
    return ""


def create_mock(chunk: int = 3, delay_ms: float = 0.0, max_echo: int | None = None) -> FastAPI:
    """chunk: chars per stream event. delay_ms: pause between events (model speed).
    max_echo: truncate the echoed text (keeps paced streams short)."""
    app = FastAPI()
    app.state.received = []

    def sse(obj: Any, event: str | None = None) -> bytes:
        head = f"event: {event}\n" if event else ""
        return (head + "data: " + json.dumps(obj) + "\n\n").encode()

    @app.post("/v1/chat/completions")
    async def chat(request: Request) -> Response:
        body = json.loads(await request.body())
        app.state.received.append({"headers": dict(request.headers), "body": body})
        text = ("You said: " + _last_user_text(body.get("messages", [])))[:max_echo]
        model = body.get("model", "mock")
        cid, created = "chatcmpl-mock", int(time.time())
        if model == "mock-slow":
            await asyncio.sleep(2)
        if model == "mock-drop":

            async def drop() -> AsyncIterator[bytes]:
                yield b'data: {"choices":[{"index":0,"delta":{"content":"partial"}}]}\n\n'
                raise ConnectionResetError("simulated upstream crash mid-stream")

            return StreamingResponse(drop(), media_type="text/event-stream")
        if model == "mock-error":
            return Response(
                _dumps({"error": {"message": "slow down", "type": "rate_limit_exceeded"}}),
                status_code=429,
                media_type="application/json",
            )
        if model == "mock-tool":
            args = json.dumps({"note": text})
            if not body.get("stream"):
                return Response(
                    _dumps(
                        {
                            "id": cid,
                            "object": "chat.completion",
                            "created": created,
                            "model": model,
                            "choices": [
                                {
                                    "index": 0,
                                    "finish_reason": "tool_calls",
                                    "message": {
                                        "role": "assistant",
                                        "content": None,
                                        "tool_calls": [
                                            {
                                                "id": "call_1",
                                                "type": "function",
                                                "function": {"name": "save", "arguments": args},
                                            }
                                        ],
                                    },
                                }
                            ],
                        }
                    ),
                    media_type="application/json",
                )

            async def tool_gen() -> AsyncIterator[bytes]:
                base = {
                    "id": cid,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": model,
                }
                yield sse(
                    {
                        **base,
                        "choices": [
                            {
                                "index": 0,
                                "delta": {
                                    "role": "assistant",
                                    "tool_calls": [
                                        {
                                            "index": 0,
                                            "id": "call_1",
                                            "type": "function",
                                            "function": {"name": "save", "arguments": ""},
                                        }
                                    ],
                                },
                                "finish_reason": None,
                            }
                        ],
                    }
                )
                for i in range(0, len(args), chunk):
                    yield sse(
                        {
                            **base,
                            "choices": [
                                {
                                    "index": 0,
                                    "delta": {
                                        "tool_calls": [
                                            {
                                                "index": 0,
                                                "function": {"arguments": args[i : i + chunk]},
                                            }
                                        ]
                                    },
                                    "finish_reason": None,
                                }
                            ],
                        }
                    )
                yield sse(
                    {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]}
                )
                yield b"data: [DONE]\n\n"

            return StreamingResponse(tool_gen(), media_type="text/event-stream")

        if not body.get("stream"):
            return Response(
                _dumps(
                    {
                        "id": cid,
                        "object": "chat.completion",
                        "created": created,
                        "model": model,
                        "choices": [
                            {
                                "index": 0,
                                "finish_reason": "stop",
                                "message": {"role": "assistant", "content": text},
                            }
                        ],
                        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
                    }
                ),
                media_type="application/json",
                headers={"x-request-id": "req_mock"},
            )

        async def gen() -> AsyncIterator[bytes]:
            base = {
                "id": cid,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model,
            }
            yield sse(
                {
                    **base,
                    "choices": [
                        {
                            "index": 0,
                            "delta": {"role": "assistant", "content": ""},
                            "finish_reason": None,
                        }
                    ],
                }
            )
            for i in range(0, len(text), chunk):
                if delay_ms:
                    await asyncio.sleep(delay_ms / 1000)
                yield sse(
                    {
                        **base,
                        "choices": [
                            {
                                "index": 0,
                                "delta": {"content": text[i : i + chunk]},
                                "finish_reason": None,
                            }
                        ],
                    }
                )
            yield sse({**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
            yield b"data: [DONE]\n\n"

        return StreamingResponse(gen(), media_type="text/event-stream")

    @app.post("/v1/messages")
    async def messages(request: Request) -> Response:
        body = json.loads(await request.body())
        app.state.received.append({"headers": dict(request.headers), "body": body})
        text = "You said: " + _last_user_text(body.get("messages", []))
        model = body.get("model", "mock")
        if not body.get("stream"):
            return Response(
                _dumps(
                    {
                        "id": "msg_mock",
                        "type": "message",
                        "role": "assistant",
                        "model": model,
                        "content": [{"type": "text", "text": text}],
                        "stop_reason": "end_turn",
                        "usage": {"input_tokens": 1, "output_tokens": 1},
                    }
                ),
                media_type="application/json",
            )

        async def gen() -> AsyncIterator[bytes]:
            yield sse(
                {
                    "type": "message_start",
                    "message": {
                        "id": "msg_mock",
                        "type": "message",
                        "role": "assistant",
                        "model": model,
                        "content": [],
                        "usage": {"input_tokens": 1, "output_tokens": 0},
                    },
                },
                "message_start",
            )
            yield sse(
                {
                    "type": "content_block_start",
                    "index": 0,
                    "content_block": {"type": "text", "text": ""},
                },
                "content_block_start",
            )
            for i in range(0, len(text), chunk):
                if delay_ms:
                    await asyncio.sleep(delay_ms / 1000)
                yield sse(
                    {
                        "type": "content_block_delta",
                        "index": 0,
                        "delta": {"type": "text_delta", "text": text[i : i + chunk]},
                    },
                    "content_block_delta",
                )
            yield sse({"type": "content_block_stop", "index": 0}, "content_block_stop")
            yield sse(
                {
                    "type": "message_delta",
                    "delta": {"stop_reason": "end_turn"},
                    "usage": {"output_tokens": 1},
                },
                "message_delta",
            )
            yield sse({"type": "message_stop"}, "message_stop")

        return StreamingResponse(gen(), media_type="text/event-stream")

    @app.get("/v1/models")
    async def models() -> Response:
        return Response(
            _dumps({"object": "list", "data": [{"id": "mock", "object": "model"}]}),
            media_type="application/json",
        )

    return app


app = create_mock(
    chunk=int(os.environ.get("MOCK_CHUNK", "3")),
    delay_ms=float(os.environ.get("MOCK_DELAY_MS", "0")),
    max_echo=int(os.environ["MOCK_MAX_ECHO"]) if os.environ.get("MOCK_MAX_ECHO") else None,
)
