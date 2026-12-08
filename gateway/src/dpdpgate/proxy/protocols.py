"""Wire-protocol adapters: where the text lives in requests, responses and stream events.

Each protocol provides:
  walk_request(body, visit)   every prompt text (messages, system, tool calls/results)
  walk_response(body, visit)  every generated text (non-streaming)
  Stream(vault)               SSE event transformer: restores placeholders across chunks
"""

from __future__ import annotations

from typing import Any

import orjson

from ..inspect import Visitor
from ..tokens import StreamRestorer, Vault
from .sse import SSEEvent

Json = Any


def json_escape(value: str) -> str:
    """Escape a value for insertion inside a JSON string literal."""
    return orjson.dumps(value).decode()[1:-1]


def _walk_obj(obj: Json, path: str, visit: Visitor) -> Json:
    if isinstance(obj, str):
        return visit(path, obj)
    if isinstance(obj, dict):
        for k in list(obj):
            obj[k] = _walk_obj(obj[k], f"{path}.{k}", visit)
    elif isinstance(obj, list):
        for i in range(len(obj)):
            obj[i] = _walk_obj(obj[i], f"{path}[{i}]", visit)
    return obj


def restore_visitor(vault: Vault) -> Visitor:
    def visit(path: str, text: str) -> str:
        # Tool-call arguments are JSON documents serialised into a string.
        return vault.restore(text, json_escape if path.endswith(".arguments") else None)

    return visit


# ---------------------------------------------------------------- OpenAI chat completions


class OpenAI:
    name = "openai"

    @staticmethod
    def walk_request(body: Json, visit: Visitor) -> None:
        if not isinstance(body, dict) or not isinstance(body.get("messages"), list):
            return
        for i, m in enumerate(body["messages"]):
            if not isinstance(m, dict):
                continue
            c = m.get("content")
            if isinstance(c, str):
                m["content"] = visit(f"messages[{i}].content", c)
            elif isinstance(c, list):
                for j, part in enumerate(c):
                    if isinstance(part, dict) and isinstance(part.get("text"), str):
                        part["text"] = visit(f"messages[{i}].content[{j}].text", part["text"])
            for k, tc in enumerate(m.get("tool_calls") or []):
                fn = tc.get("function") if isinstance(tc, dict) else None
                if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                    fn["arguments"] = visit(
                        f"messages[{i}].tool_calls[{k}].function.arguments", fn["arguments"]
                    )

    @staticmethod
    def walk_response(body: Json, visit: Visitor) -> None:
        if not isinstance(body, dict):
            return
        for i, ch in enumerate(body.get("choices") or []):
            msg = ch.get("message") if isinstance(ch, dict) else None
            if not isinstance(msg, dict):
                continue
            if isinstance(msg.get("content"), str):
                msg["content"] = visit(f"choices[{i}].message.content", msg["content"])
            for k, tc in enumerate(msg.get("tool_calls") or []):
                fn = tc.get("function") if isinstance(tc, dict) else None
                if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                    fn["arguments"] = visit(
                        f"choices[{i}].message.tool_calls[{k}].function.arguments", fn["arguments"]
                    )

    class Stream:
        def __init__(self, vault: Vault) -> None:
            self._vault = vault
            self._content: dict[int, StreamRestorer] = {}
            self._args: dict[tuple[int, int], StreamRestorer] = {}
            self._template: dict[str, Any] | None = None
            self.raw_text: list[str] = []  # upstream output before restore, for inspection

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

        def _flush_choice(self, i: int, delta: dict[str, Any]) -> None:
            r = self._content.pop(i, None)
            if r is not None and r.pending:
                delta["content"] = (delta.get("content") or "") + r.flush()
            for (ci, k), ar in list(self._args.items()):
                if ci != i:
                    continue
                del self._args[(ci, k)]
                if not ar.pending:
                    continue
                tcs = delta.setdefault("tool_calls", [])
                tc = next((t for t in tcs if t.get("index") == k), None)
                if tc is None:
                    tc = {"index": k, "function": {"arguments": ""}}
                    tcs.append(tc)
                fn = tc.setdefault("function", {})
                fn["arguments"] = (fn.get("arguments") or "") + ar.flush()

        def on_event(self, ev: SSEEvent) -> list[SSEEvent]:
            if ev.data is None:
                return [ev]
            if ev.data.strip() == "[DONE]":
                return [*self._drain(), ev]
            try:
                obj = orjson.loads(ev.data)
            except orjson.JSONDecodeError:
                return [ev]
            if not isinstance(obj, dict):
                return [ev]
            self._template = {k: obj[k] for k in ("id", "object", "created", "model") if k in obj}
            for ch in obj.get("choices") or []:
                if not isinstance(ch, dict):
                    continue
                i = ch.get("index", 0)
                delta = ch.get("delta")
                if not isinstance(delta, dict):
                    continue
                c = delta.get("content")
                if isinstance(c, str):
                    self.raw_text.append(c)
                    delta["content"] = self._c(i).feed(c)
                for tc in delta.get("tool_calls") or []:
                    fn = tc.get("function") if isinstance(tc, dict) else None
                    if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                        self.raw_text.append(fn["arguments"])
                        fn["arguments"] = self._a(i, tc.get("index", 0)).feed(fn["arguments"])
                if ch.get("finish_reason"):
                    self._flush_choice(i, delta)
            ev.data = orjson.dumps(obj).decode()
            return [ev]

        def _drain(self) -> list[SSEEvent]:
            """Upstream ended without finish_reason: emit what is still held back."""
            out: list[SSEEvent] = []
            choices = {i for i in self._content} | {i for i, _ in self._args}
            for i in sorted(choices):
                delta: dict[str, Any] = {}
                self._flush_choice(i, delta)
                if delta:
                    obj = {
                        **(self._template or {"object": "chat.completion.chunk"}),
                        "choices": [{"index": i, "delta": delta, "finish_reason": None}],
                    }
                    out.append(SSEEvent(data=orjson.dumps(obj).decode()))
            return out

        def finish(self) -> list[SSEEvent]:
            return self._drain()


# ---------------------------------------------------------------- Anthropic messages


class Anthropic:
    name = "anthropic"

    @staticmethod
    def _walk_blocks(blocks: list[Any], path: str, visit: Visitor) -> None:
        for j, b in enumerate(blocks):
            if not isinstance(b, dict):
                continue
            p = f"{path}[{j}]"
            t = b.get("type")
            if t == "text" and isinstance(b.get("text"), str):
                b["text"] = visit(f"{p}.text", b["text"])
            elif t == "tool_use" and "input" in b:
                b["input"] = _walk_obj(b["input"], f"{p}.input", visit)
            elif t == "tool_result":
                c = b.get("content")
                if isinstance(c, str):
                    b["content"] = visit(f"{p}.content", c)
                elif isinstance(c, list):
                    Anthropic._walk_blocks(c, f"{p}.content", visit)

    @staticmethod
    def walk_request(body: Json, visit: Visitor) -> None:
        if not isinstance(body, dict):
            return
        s = body.get("system")
        if isinstance(s, str):
            body["system"] = visit("system", s)
        elif isinstance(s, list):
            Anthropic._walk_blocks(s, "system", visit)
        for i, m in enumerate(body.get("messages") or []):
            if not isinstance(m, dict):
                continue
            c = m.get("content")
            if isinstance(c, str):
                m["content"] = visit(f"messages[{i}].content", c)
            elif isinstance(c, list):
                Anthropic._walk_blocks(c, f"messages[{i}].content", visit)

    @staticmethod
    def walk_response(body: Json, visit: Visitor) -> None:
        if isinstance(body, dict) and isinstance(body.get("content"), list):
            Anthropic._walk_blocks(body["content"], "content", visit)

    class Stream:
        def __init__(self, vault: Vault) -> None:
            self._vault = vault
            self._blocks: dict[int, tuple[str, StreamRestorer]] = {}
            self.raw_text: list[str] = []

        def on_event(self, ev: SSEEvent) -> list[SSEEvent]:
            if ev.data is None or ev.event not in ("content_block_delta", "content_block_stop"):
                return [ev]
            try:
                obj = orjson.loads(ev.data)
            except orjson.JSONDecodeError:
                return [ev]
            i = obj.get("index", 0)
            if ev.event == "content_block_stop":
                return [*self._flush(i), ev]
            delta = obj.get("delta") or {}
            kind = delta.get("type")
            if kind == "text_delta" and isinstance(delta.get("text"), str):
                field_name, esc = "text", None
            elif kind == "input_json_delta" and isinstance(delta.get("partial_json"), str):
                field_name, esc = "partial_json", json_escape
            else:
                return [ev]
            entry = self._blocks.get(i)
            if entry is None:
                entry = self._blocks[i] = (kind, StreamRestorer(self._vault, esc))
            self.raw_text.append(delta[field_name])
            delta[field_name] = entry[1].feed(delta[field_name])
            ev.data = orjson.dumps(obj).decode()
            return [ev]

        def _flush(self, i: int) -> list[SSEEvent]:
            entry = self._blocks.pop(i, None)
            if entry is None or not entry[1].pending:
                return []
            kind, r = entry
            field_name = "text" if kind == "text_delta" else "partial_json"
            obj = {
                "type": "content_block_delta",
                "index": i,
                "delta": {"type": kind, field_name: r.flush()},
            }
            return [SSEEvent(event="content_block_delta", data=orjson.dumps(obj).decode())]

        def finish(self) -> list[SSEEvent]:
            out: list[SSEEvent] = []
            for i in sorted(self._blocks):
                out += self._flush(i)
            return out
