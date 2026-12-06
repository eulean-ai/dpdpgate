"""Minimal Server-Sent Events codec (enough for OpenAI and Anthropic streams).

SSEDecoder is push-based: feed it whatever bytes arrived from the network and get back every
event completed so far. The gateway forwards all events of one network read as one write,
which keeps per-event overhead low on token-by-token streams.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(slots=True)
class SSEEvent:
    event: str | None = None
    data: str | None = None
    other: list[str] = field(default_factory=list)  # id:, retry:, comments: passed through

    def encode(self) -> bytes:
        parts = list(self.other)
        if self.event is not None:
            parts.append(f"event: {self.event}")
        if self.data is not None:
            parts.extend(f"data: {line}" for line in self.data.split("\n"))
        return ("\n".join(parts) + "\n\n").encode()


class SSEDecoder:
    def __init__(self) -> None:
        self._buf = ""
        self._ev = SSEEvent()
        self._data: list[str] = []
        self._dirty = False
        self._pending_cr = False

    def _line(self, line: str, out: list[SSEEvent]) -> None:
        if line == "":
            if self._dirty:
                self._ev.data = "\n".join(self._data) if self._data else None
                out.append(self._ev)
            self._ev, self._data, self._dirty = SSEEvent(), [], False
            return
        self._dirty = True
        if line.startswith("data:"):
            self._data.append(line[6:] if line.startswith("data: ") else line[5:])
        elif line.startswith("event:"):
            self._ev.event = line[6:].strip()
        else:
            self._ev.other.append(line)

    def feed(self, chunk: str) -> list[SSEEvent]:
        out: list[SSEEvent] = []
        if self._pending_cr and chunk.startswith("\n"):
            chunk = chunk[1:]
        self._pending_cr = chunk.endswith("\r")
        buf = (self._buf + chunk).replace("\r\n", "\n").replace("\r", "\n")
        *lines, self._buf = buf.split("\n")
        for line in lines:
            self._line(line, out)
        return out

    def close(self) -> list[SSEEvent]:
        out: list[SSEEvent] = []
        if self._buf:
            self._line(self._buf, out)
            self._buf = ""
        self._line("", out)
        return out
