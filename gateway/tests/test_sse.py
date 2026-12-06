from __future__ import annotations

import random

from dpdpgate.proxy.sse import SSEDecoder, SSEEvent

STREAM = (
    'event: message_start\ndata: {"a": 1}\n\n'
    ": keep-alive comment\n\n"
    "data: line1\ndata: line2\n\n"
    'id: 7\nevent: content_block_delta\ndata: {"t": "x"}\n\n'
    "data: [DONE]\n\n"
)


def decode(chunks: list[str]) -> list[SSEEvent]:
    d = SSEDecoder()
    out = [e for c in chunks for e in d.feed(c)]
    return out + d.close()


def test_decode_whole() -> None:
    evs = decode([STREAM])
    assert [(e.event, e.data) for e in evs] == [
        ("message_start", '{"a": 1}'),
        (None, None),
        (None, "line1\nline2"),
        ("content_block_delta", '{"t": "x"}'),
        (None, "[DONE]"),
    ]
    assert evs[3].other == ["id: 7"]
    assert evs[1].other == [": keep-alive comment"]


def test_decode_any_split_and_crlf() -> None:
    want = [(e.event, e.data, e.other) for e in decode([STREAM])]
    rnd = random.Random(5)
    for src in (STREAM, STREAM.replace("\n", "\r\n")):
        for _ in range(300):
            cuts = sorted(rnd.sample(range(1, len(src)), rnd.randint(1, 20)))
            parts = [src[i:j] for i, j in zip([0, *cuts], [*cuts, len(src)], strict=True)]
            assert [(e.event, e.data, e.other) for e in decode(parts)] == want


def test_roundtrip_encode() -> None:
    for e in decode([STREAM]):
        if e.data is not None:
            again = decode([e.encode().decode()])
            assert (again[0].event, again[0].data) == (e.event, e.data)


def test_unterminated_last_event_flushed_on_close() -> None:
    assert [e.data for e in decode(["data: tail"])] == ["tail"]
