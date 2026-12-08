from __future__ import annotations

from dpdpgate.ratelimit import RateLimiter


def test_default_applies_when_app_has_no_override() -> None:
    rl = RateLimiter(2)
    assert [rl.allow("a") for _ in range(3)] == [True, True, False]


def test_app_zero_means_unlimited_even_with_default() -> None:
    rl = RateLimiter(2)
    assert all(rl.allow("a", 0) for _ in range(100))


def test_app_override_beats_default() -> None:
    rl = RateLimiter(100)
    assert [rl.allow("a", 1) for _ in range(2)] == [True, False]


def test_apps_are_isolated() -> None:
    rl = RateLimiter(1)
    assert rl.allow("a") and rl.allow("b") and not rl.allow("a")
