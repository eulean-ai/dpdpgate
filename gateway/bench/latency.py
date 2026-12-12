"""Gateway added-latency benchmark.

Processes (uvicorn, uvloop + httptools, 1 worker each):
  fast mock   - answers instantly, streams the echo in 3-char events with no delay
  paced mock  - streams like a real model: 4-char tokens every 20 ms (~50 tok/s), 400 chars
  gateway     - dpdp + secrets packs, audit to a JSONL file

Each scenario sends identical requests (a) straight to the mock and (b) through the gateway.
Added latency = (b) - (a) at the same percentile.

  A. sequential  - one request at a time: the pure per-request cost of the gateway
  B. open loop   - fixed arrival rate (requests start on schedule whether or not earlier ones
                   finished), the honest way to measure latency under load
  C. paced streams under load - concurrent realistic streams; TTFB and total added

Everything (load generator, mocks, gateway) shares one laptop, so B/C include contention
that a dedicated gateway host would not have.

    uv run python bench/latency.py [--n 2000] [--rps 100,300,1000] [--seconds 10]
"""

from __future__ import annotations

import argparse
import asyncio
import os
import platform
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

import aiohttp
import httpx
import yaml

from dpdpgate import jsonio

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from dpdpgate.config import hash_key, new_gateway_key  # noqa: E402
from dpdpgate.fakes import Fakes  # noqa: E402


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_up(url: str) -> None:
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        try:
            httpx.get(url, timeout=0.5)
            return
        except httpx.HTTPError:
            time.sleep(0.05)
    raise RuntimeError(f"{url} did not start")


def prompt(f: Fakes, kind: str) -> str:
    if kind == "clean":
        return "Summarise our refund policy for a customer in two sentences. " * 30
    # ~1.7 KB support ticket; identifiers up front so paced (truncated) echoes include them
    return (
        f"Ticket 4471: customer Ravi (aadhaar {f.aadhaar()}, PAN {f.pan()}) called from "
        f"{f.mobile()} about a failed UPI payment to {f.upi()}. Refund to A/c no "
        f"{f.bank_account()} IFSC {f.ifsc()}. Email {f.email()}. Vehicle {f.vehicle()} "
        "insurance renewal also pending. "
        + "Customer says the app showed an error during payment and the amount was debited. "
        * 18
    )


def pct(xs: list[float], p: float) -> float:
    xs = sorted(xs)
    return xs[min(len(xs) - 1, round(p / 100 * (len(xs) - 1)))]


@dataclass
class Sample:
    total: list[float]
    ttfb: list[float]


async def _one(
    c: aiohttp.ClientSession, url: str, h: dict[str, str], body: bytes, stream: bool, s: Sample
) -> None:
    t = time.perf_counter()
    async with c.post(url, data=body, headers=h) as r:
        first = None
        async for _ in r.content.iter_any():
            if first is None:
                first = time.perf_counter()
        assert r.status == 200, r.status
    if stream:
        s.ttfb.append(((first or time.perf_counter()) - t) * 1000)
    s.total.append((time.perf_counter() - t) * 1000)


def client(conc: int) -> aiohttp.ClientSession:
    # aiohttp, not httpx: httpx's pool degrades past a few hundred req/s and would
    # measure the load generator instead of the gateway.
    return aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(limit=conc), timeout=aiohttp.ClientTimeout(total=60)
    )


async def sequential(url: str, h: dict[str, str], body: bytes, n: int, stream: bool) -> Sample:
    async with client(4) as c:
        warm = Sample([], [])
        for _ in range(min(200, n)):
            await _one(c, url, h, body, stream, warm)
        s = Sample([], [])
        for _ in range(n):
            await _one(c, url, h, body, stream, s)
    return s


async def open_loop(
    url: str, h: dict[str, str], body: bytes, rps: float, seconds: float, stream: bool
) -> Sample:
    async with client(2000) as c:
        warm = Sample([], [])
        await asyncio.gather(*(_one(c, url, h, body, stream, warm) for _ in range(50)))
        s = Sample([], [])
        tasks = []
        start = time.perf_counter()
        for i in range(int(rps * seconds)):
            delay = start + i / rps - time.perf_counter()
            if delay > 0:
                await asyncio.sleep(delay)
            tasks.append(asyncio.create_task(_one(c, url, h, body, stream, s)))
        await asyncio.gather(*tasks)
    return s


def inspect_only(text: str, n: int) -> list[float]:
    from dpdpgate.catalog import load_catalog
    from dpdpgate.inspect import Inspector
    from dpdpgate.policy import Policy, compile_policy
    from dpdpgate.proxy.protocols import OpenAI

    insp = Inspector(compile_policy(Policy(packs=["dpdp", "secrets"]), load_catalog()))
    out = []
    for _ in range(n):
        body = {"model": "m", "messages": [{"role": "user", "content": text}]}
        t = time.perf_counter()
        res = insp.inspect(body, OpenAI.walk_request)
        Inspector.apply(body, OpenAI.walk_request, res)
        out.append((time.perf_counter() - t) * 1000)
    return out


def row(label: str, d: Sample, g: Sample, ttfb: bool) -> str:
    cells = [
        pct(d.total, 50),
        pct(d.total, 95),
        pct(g.total, 50),
        pct(g.total, 95),
        pct(g.total, 50) - pct(d.total, 50),
        pct(g.total, 95) - pct(d.total, 95),
    ]
    tt = (
        f"{pct(g.ttfb, 50) - pct(d.ttfb, 50):.2f} / {pct(g.ttfb, 95) - pct(d.ttfb, 95):.2f}"
        if ttfb
        else "-"
    )
    return (
        f"| {label} | "
        + " | ".join(f"{x:.2f}" for x in cells[:4])
        + f" | **{cells[4]:.2f}** | **{cells[5]:.2f}** | {tt} |"
    )


HEADER = (
    "| scenario | direct p50 | direct p95 | via gw p50 | via gw p95 | **added p50** "
    "| **added p95** | TTFB added p50 / p95 |\n|---|---|---|---|---|---|---|---|"
)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=2000)
    ap.add_argument("--rps", default="100,300,1000")
    ap.add_argument("--seconds", type=float, default=10)
    ap.add_argument("--streams-rps", type=float, default=25)
    a = ap.parse_args()

    fport, pport, gport = free_port(), free_port(), free_port()
    keys = {"fast": new_gateway_key(), "paced": new_gateway_key()}
    tmp = Path(tempfile.mkdtemp())
    cfg = tmp / "gateway.yaml"
    cfg.write_text(
        yaml.safe_dump(
            {
                "apps": [
                    {
                        "id": name,
                        "tenant": "bench",
                        "key_sha256": hash_key(k),
                        "upstreams": {"openai": {"base_url": f"http://127.0.0.1:{port}/v1"}},
                        "policy": {"packs": ["dpdp", "secrets"]},
                        "rate_limit_rpm": 0,
                    }
                    for (name, k), port in zip(keys.items(), (fport, pport), strict=True)
                ]
            }
        )
    )
    env = {
        **os.environ,
        "PYTHONPATH": f"{ROOT}:{ROOT / 'src'}",
        "DPDPGATE_CONFIG_PATH": str(cfg),
        "DPDPGATE_AUDIT_HMAC_KEY": "b" * 40,
        "DPDPGATE_AUDIT_LOG_PATH": str(tmp / "audit.jsonl"),
        "DPDPGATE_RATE_LIMIT_RPM": "0",
    }
    uv = [
        sys.executable,
        "-m",
        "uvicorn",
        "--loop",
        "uvloop",
        "--http",
        "httptools",
        "--no-access-log",
        "--log-level",
        "warning",
    ]
    paced_env = {**env, "MOCK_CHUNK": "4", "MOCK_DELAY_MS": "20", "MOCK_MAX_ECHO": "400"}
    procs = [
        subprocess.Popen([*uv, "tools.mock_upstream:app", "--port", str(fport)], env=env, cwd=ROOT),
        subprocess.Popen(
            [*uv, "tools.mock_upstream:app", "--port", str(pport)], env=paced_env, cwd=ROOT
        ),
        subprocess.Popen(
            [*uv, "dpdpgate.app:main_app", "--factory", "--port", str(gport)], env=env, cwd=ROOT
        ),
    ]
    try:
        for p in (fport, pport):
            wait_up(f"http://127.0.0.1:{p}/v1/models")
        wait_up(f"http://127.0.0.1:{gport}/healthz")
        f = Fakes(7)
        texts = {k: prompt(f, k) for k in ("clean", "pii")}
        url = "/v1/chat/completions"
        direct_h = {"content-type": "application/json", "authorization": "Bearer sk-x"}
        gw = {n: {**direct_h, "x-dpdpgate-key": k} for n, k in keys.items()}

        def body(kind: str, stream: bool) -> bytes:
            return jsonio.dumps(
                {
                    "model": "mock",
                    "stream": stream,
                    "messages": [{"role": "user", "content": texts[kind]}],
                }
            )

        print(
            f"# DPDP Gate latency benchmark\n\n{platform.platform()}, {os.cpu_count()} cores, "
            f"Python {platform.python_version()}. All times ms.\n"
        )

        print(f"## A. Sequential (n={a.n}), fast mock\n\n{HEADER}")
        for kind in ("clean", "pii"):
            for stream in (False, True):
                b = body(kind, stream)
                d = asyncio.run(
                    sequential(f"http://127.0.0.1:{fport}{url}", direct_h, b, a.n, stream)
                )
                g = asyncio.run(
                    sequential(f"http://127.0.0.1:{gport}{url}", gw["fast"], b, a.n, stream)
                )
                print(
                    row(
                        f"{kind} {len(texts[kind])}B, {'stream' if stream else 'non-stream'}",
                        d,
                        g,
                        stream,
                    )
                )

        print(
            f"\n## B. Open loop, non-stream, pii prompt, {a.seconds:.0f}s per cell, fast mock"
            f"\n\n{HEADER}"
        )
        for rps in (float(x) for x in a.rps.split(",")):
            b = body("pii", False)
            d = asyncio.run(
                open_loop(f"http://127.0.0.1:{fport}{url}", direct_h, b, rps, a.seconds, False)
            )
            g = asyncio.run(
                open_loop(f"http://127.0.0.1:{gport}{url}", gw["fast"], b, rps, a.seconds, False)
            )
            print(row(f"{rps:.0f} req/s", d, g, False))

        conc = a.streams_rps * 2.1  # each paced stream lasts ~2.1 s
        print(
            f"\n## C. Paced streams (50 tok/s, 100 tokens), pii prompt, open loop "
            f"{a.streams_rps:.0f} new streams/s (~{conc:.0f} concurrent), {a.seconds:.0f}s"
            f"\n\n{HEADER}"
        )
        b = body("pii", True)
        d = asyncio.run(
            open_loop(f"http://127.0.0.1:{pport}{url}", direct_h, b, a.streams_rps, a.seconds, True)
        )
        g = asyncio.run(
            open_loop(
                f"http://127.0.0.1:{gport}{url}", gw["paced"], b, a.streams_rps, a.seconds, True
            )
        )
        print(row("paced streams", d, g, True))

        print("\n## D. Inspection only (in-process detect + decide + transform, 5000 runs)\n")
        for kind in ("clean", "pii"):
            ins = inspect_only(texts[kind], 5000)
            print(
                f"- {kind} {len(texts[kind])}B: p50 {statistics.median(ins):.3f}, "
                f"p95 {pct(ins, 95):.3f}, p99 {pct(ins, 99):.3f}"
            )
    finally:
        for p in procs:
            p.terminate()
            p.wait(5)


if __name__ == "__main__":
    main()
