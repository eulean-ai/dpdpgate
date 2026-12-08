"""Upstream HTTP client (aiohttp).

Why not httpx: httpcore 1.0.x rescans its pool with O(connections^2) work on every request
event. Once a burst leaves dozens of keep-alive connections, a gateway at a few hundred
req/s spirals into multi-second latency (reproduced in bench; see docs/ARCHITECTURE.md).
aiohttp's connector does not have this problem.
"""

from __future__ import annotations

import codecs
from collections.abc import AsyncIterator, Mapping

import aiohttp


class UpstreamError(Exception):
    """Network-level failure talking to the provider (not an HTTP error status)."""

    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self.kind = kind


def _kind(e: BaseException) -> str:
    if isinstance(e, TimeoutError):
        return "timeout"
    if isinstance(e, aiohttp.ClientConnectorError):
        return "connect"
    return type(e).__name__


class UpstreamResponse:
    def __init__(self, resp: aiohttp.ClientResponse) -> None:
        self._r = resp
        self.status = resp.status
        self.headers: Mapping[str, str] = resp.headers

    async def read(self) -> bytes:
        try:
            return await self._r.read()
        except (aiohttp.ClientError, TimeoutError) as e:
            raise UpstreamError(_kind(e)) from None
        finally:
            self._r.release()

    async def iter_text(self) -> AsyncIterator[str]:
        """Decoded text as it arrives off the socket (multi-byte chars never split)."""
        dec = codecs.getincrementaldecoder("utf-8")(errors="replace")
        try:
            async for chunk in self._r.content.iter_any():
                if text := dec.decode(chunk):
                    yield text
            if tail := dec.decode(b"", final=True):
                yield tail
        except (aiohttp.ClientError, TimeoutError) as e:
            raise UpstreamError(_kind(e)) from None

    def close(self) -> None:
        self._r.close()


class UpstreamClient:
    def __init__(self, connect_timeout_s: float, read_timeout_s: float, user_agent: str) -> None:
        self._timeout = aiohttp.ClientTimeout(
            total=None, sock_connect=connect_timeout_s, sock_read=read_timeout_s
        )
        self._ua = user_agent
        self._session: aiohttp.ClientSession | None = None

    async def start(self) -> None:
        self._session = aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(
                limit=2000, limit_per_host=0, ttl_dns_cache=300, keepalive_timeout=30
            ),
            timeout=self._timeout,
            headers={"user-agent": self._ua},
            # never send cookies a provider sets back on behalf of another tenant
            cookie_jar=aiohttp.DummyCookieJar(),
        )

    async def close(self) -> None:
        if self._session is not None:
            await self._session.close()

    async def request(
        self, method: str, url: str, headers: dict[str, str], body: bytes | None = None
    ) -> UpstreamResponse:
        assert self._session is not None, "UpstreamClient.start() not called"
        try:
            resp = await self._session.request(
                method, url, data=body, headers=headers, allow_redirects=False
            )
        except (aiohttp.ClientError, TimeoutError) as e:
            raise UpstreamError(_kind(e)) from None
        return UpstreamResponse(resp)
