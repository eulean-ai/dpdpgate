from __future__ import annotations

import itertools

from dpdpgate import jsonio
from dpdpgate.proxy.protocols import json_escape
from dpdpgate.tokens import StreamRestorer, Vault


def test_same_value_same_token_across_formats() -> None:
    v = Vault()
    t1 = v.token("AADHAAR", "2345 6789 0124")
    t2 = v.token("AADHAAR", "234567890124")
    t3 = v.token("AADHAAR", "3456 7890 1235")
    assert t1 == t2 == "[AADHAAR_1]"
    assert t3 == "[AADHAAR_2]"
    assert v.restore("a [AADHAAR_1] b [AADHAAR_2]") == "a 2345 6789 0124 b 3456 7890 1235"


def test_unknown_placeholder_left_alone() -> None:
    v = Vault()
    v.token("PAN", "ABCPE1234F")
    assert v.restore("[PAN_2] [EMAIL_1] [PAN_1]") == "[PAN_2] [EMAIL_1] ABCPE1234F"


def test_placeholder_already_in_input_is_never_issued() -> None:
    v = Vault(haystack="user literally typed [PAN_1] here")
    assert v.token("PAN", "ABCPE1234F") == "[PAN_2]"
    assert v.restore("[PAN_1]") == "[PAN_1]"


def _stream(v: Vault, chunks: list[str], escape: bool = False) -> str:
    r = StreamRestorer(v, json_escape if escape else None)
    return "".join(r.feed(c) for c in chunks) + r.flush()


def test_stream_restore_every_split_point() -> None:
    v = Vault()
    a = v.token("AADHAAR", "2345 6789 0124")
    p = v.token("PAN", "ABCPE1234F")
    text = f"Hi {a}, PAN {p}. Bracket [note] and [AAD and [PAN_9] stay. End {a}"
    expected = v.restore(text)
    assert "2345 6789 0124" in expected and "[note]" in expected and "[PAN_9]" in expected
    # every way to cut the stream into 2 and 3 pieces
    for i in range(len(text) + 1):
        assert _stream(v, [text[:i], text[i:]]) == expected
    for i, j in itertools.combinations(range(len(text) + 1), 2):
        assert _stream(v, [text[:i], text[i:j], text[j:]]) == expected
    # one char at a time
    assert _stream(v, list(text)) == expected


def test_stream_restore_holds_back_minimum() -> None:
    v = Vault()
    v.token("PAN", "ABCPE1234F")
    r = StreamRestorer(v)
    assert r.feed("hello [PA") == "hello "
    assert r.feed("N_1] bye") == "ABCPE1234F bye"
    assert r.feed("x[") == "x"
    assert r.feed("1, 2]") == "[1, 2]"  # not a placeholder: released


def test_stream_restore_no_vault_is_passthrough() -> None:
    r = StreamRestorer(Vault())
    assert r.feed("[PA") == "[PA"


def test_stream_restore_json_escaped_inside_tool_args() -> None:
    v = Vault()
    v.token("NAME", 'Ravi "R" Kumar')
    args = '{"who": "[NAME_1]"}'
    out = _stream(v, [args[:9], args[9:13], args[13:]], escape=True)
    assert jsonio.loads(out) == {"who": 'Ravi "R" Kumar'}
