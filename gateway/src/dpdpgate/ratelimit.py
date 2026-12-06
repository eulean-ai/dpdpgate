"""Per-app token bucket. In-process: correct for one replica. M2 moves it to Postgres/Redis."""

from __future__ import annotations

import time


class RateLimiter:
    def __init__(self, default_rpm: int) -> None:
        self._default = default_rpm
        self._buckets: dict[str, tuple[float, float]] = {}  # app -> (tokens, last_ts)

    def allow(self, app_id: str, rpm: int | None = None) -> bool:
        """rpm: app override (None = gateway default). 0 or less = unlimited."""
        rate = self._default if rpm is None else rpm
        if rate <= 0:
            return True
        cap = float(rate)
        now = time.monotonic()
        tokens, last = self._buckets.get(app_id, (cap, now))
        tokens = min(cap, tokens + (now - last) * rate / 60.0)
        if tokens < 1.0:
            self._buckets[app_id] = (tokens, now)
            return False
        self._buckets[app_id] = (tokens - 1.0, now)
        return True
