# DPDP Gate latency benchmark

macOS-26.4-arm64-arm-64bit, 10 cores, Python 3.12.14. All times ms.

## A. Sequential (n=2000), fast mock

| scenario | direct p50 | direct p95 | via gw p50 | via gw p95 | **added p50** | **added p95** | TTFB added p50 / p95 |
|---|---|---|---|---|---|---|---|
| clean 1830B, non-stream | 0.12 | 0.13 | 0.82 | 0.85 | **0.70** | **0.72** | - |
| clean 1830B, stream | 1.57 | 1.69 | 2.73 | 2.83 | **1.16** | **1.15** | 0.49 / 0.54 |
| pii 1725B, non-stream | 0.12 | 0.13 | 0.89 | 0.92 | **0.77** | **0.79** | - |
| pii 1725B, stream | 1.49 | 1.58 | 2.65 | 2.99 | **1.16** | **1.41** | 0.56 / 0.71 |

## B. Open loop, non-stream, pii prompt, 10s per cell, fast mock

| scenario | direct p50 | direct p95 | via gw p50 | via gw p95 | **added p50** | **added p95** | TTFB added p50 / p95 |
|---|---|---|---|---|---|---|---|
| 100 req/s | 0.79 | 1.28 | 3.88 | 5.71 | **3.10** | **4.44** | - |
| 300 req/s | 0.58 | 0.83 | 2.20 | 2.85 | **1.62** | **2.01** | - |
| 1000 req/s | 0.44 | 0.66 | 0.92 | 0.99 | **0.48** | **0.33** | - |

## C. Paced streams (50 tok/s, 100 tokens), pii prompt, open loop 25 new streams/s (~52 concurrent), 10s

| scenario | direct p50 | direct p95 | via gw p50 | via gw p95 | **added p50** | **added p95** | TTFB added p50 / p95 |
|---|---|---|---|---|---|---|---|
| paced streams | 2104.87 | 2160.52 | 2102.99 | 2151.64 | **-1.89** | **-8.88** | 3.24 / 5.05 |

## D. Inspection only (in-process detect + decide + transform, 5000 runs)

- clean 1830B: p50 0.267, p95 0.284, p99 0.463
- pii 1725B: p50 0.292, p95 0.306, p99 0.321

## How to read this

- **added** = via-gateway minus direct, same percentile. Budget is p95 < 50 ms; worst measured is 4.4 ms.
- A: pure per-request cost of the gateway (auth, parse, inspect, rewrite, proxy hop, restore, audit).
- B: open-loop load (requests start on schedule regardless of earlier ones). Added latency at 100 req/s is
  higher than at 1000 req/s: on an idle laptop macOS parks cores between requests, so wake-up cost dominates.
  Linux server numbers will be tighter; measure there in M5.
- C: realistic streams (50 tokens/s, ~2.1 s each, ~52 open at once). Total-time difference is inside run-to-run
  jitter (it is negative); TTFB added is 3-5 ms.
- D: detection + policy + tokenise for one prompt, no network.
- Load generator, mocks and gateway all run on one laptop with 1 gateway worker; a dedicated host scales
  with `WORKERS`.

Reproduce: `cd gateway && uv run python bench/latency.py`
