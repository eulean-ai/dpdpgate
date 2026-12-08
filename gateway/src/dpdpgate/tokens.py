"""Per-request tokenisation vault and streaming-safe restoration.

Tokenise replaces a value with a placeholder like [AADHAAR_1]. The same value (ignoring
spaces/hyphens/case) gets the same placeholder within one request, so the model can still
reason about "the same person". The vault lives only in memory for one request.
"""

from __future__ import annotations

import re
from collections.abc import Callable

PLACEHOLDER = re.compile(r"\[([A-Z][A-Z_]*_[1-9]\d*)\]")
# A suffix that could still grow into a placeholder: "[", "[AAD", "[AADHAAR_", "[AADHAAR_1".
_PARTIAL = re.compile(r"\[(?:[A-Z][A-Z_]*(?:[1-9]\d*)?)?")

Escape = Callable[[str], str]


def _norm(value: str) -> str:
    return re.sub(r"[\s\-]", "", value).upper()


class Vault:
    def __init__(self, haystack: str = "") -> None:
        # haystack: all request text. A placeholder already present in the input is never
        # issued, so a literal "[PAN_1]" typed by the user cannot be restored into real data.
        self._haystack = haystack
        self._by_key: dict[tuple[str, str], str] = {}
        self._values: dict[str, str] = {}
        self._counters: dict[str, int] = {}
        self.max_len = 0

    def __len__(self) -> int:
        return len(self._values)

    def token(self, label: str, value: str) -> str:
        key = (label, _norm(value))
        tok = self._by_key.get(key)
        if tok is not None:
            return tok
        n = self._counters.get(label, 0)
        while True:
            n += 1
            tok = f"[{label}_{n}]"
            if tok not in self._haystack:
                break
        self._counters[label] = n
        self._by_key[key] = tok
        self._values[tok[1:-1]] = value
        self.max_len = max(self.max_len, len(tok))
        return tok

    def restore(self, text: str, escape: Escape | None = None) -> str:
        if not self._values or "[" not in text:
            return text

        def sub(m: re.Match[str]) -> str:
            v = self._values.get(m.group(1))
            if v is None:
                return m.group(0)
            return escape(v) if escape else v

        return PLACEHOLDER.sub(sub, text)


class StreamRestorer:
    """Restores placeholders in a text stream whose chunks may split a placeholder anywhere.

    feed() returns text that is safe to emit now; a suffix that might be the start of a
    placeholder is held back until it completes or provably is not one. flush() at end.
    """

    def __init__(self, vault: Vault, escape: Escape | None = None) -> None:
        self._vault = vault
        self._escape = escape
        self._buf = ""

    def feed(self, chunk: str) -> str:
        if not self._vault:
            return chunk
        buf = self._buf + chunk
        cut = buf.rfind("[")
        if cut != -1 and len(buf) - cut <= self._vault.max_len and _PARTIAL.fullmatch(buf, cut):
            emit, self._buf = buf[:cut], buf[cut:]
        else:
            emit, self._buf = buf, ""
        return self._vault.restore(emit, self._escape)

    def flush(self) -> str:
        out, self._buf = self._buf, ""
        return self._vault.restore(out, self._escape)

    @property
    def pending(self) -> bool:
        return bool(self._buf)
