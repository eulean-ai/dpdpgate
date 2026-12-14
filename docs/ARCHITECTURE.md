# DPDP Gate - Architecture and v1 plan

Design notes and roadmap. Product of Eulean AI Pvt Ltd.

## 1. What it does

Apps and agents point their LLM base URL at DPDP Gate. For every request the gateway:

1. authenticates the app (gateway key) and applies its rate limit and body size limit
2. finds personal data and secrets in every prompt text (messages, system, tool calls, tool results)
3. decides per finding using the app's policy: `allow`, `flag`, `tokenise`, `redact`, `block`
4. forwards the rewritten request to the customer's own provider with the customer's own key
5. restores tokenised values in the answer (streamed or not), inspects the answer for new personal data
6. writes an audit event with no raw personal data (keyed hashes + masked values)

```
 client app / agent
   |  OpenAI SDK base_url=https://gate/v1      Anthropic SDK base_url=https://gate
   v
 +------------------------------- DPDP Gate (FastAPI, uvloop) -------------------------------+
 | auth -> rate limit -> size limit -> parse                                                  |
 |   -> protocol walker (OpenAI | Anthropic) yields every text with a path                     |
 |   -> Inspector: detectors the policy needs -> overlap resolution -> rule per finding       |
 |   -> block? 403 naming rule + reason + path (never the value)                              |
 |   -> apply: [AADHAAR_1] placeholders (per-request vault) / [REDACTED:CARD]                 |
 |   -> upstream (aiohttp) --------------------------------------------> customer's provider  |
 |   <- non-stream: restore placeholders in JSON          <------------- OpenAI, Anthropic,   |
 |   <- stream: SSE decoder -> per-block StreamRestorer -> SSE encoder     Gemini, Azure,     |
 |   -> response inspection (flag) -> audit sink                           vLLM, Ollama ...   |
 +--------------------------------------------------------------------------------------------+
```

## 2. Components (gateway/src/dpdpgate)

| module | responsibility |
|---|---|
| `detect/` | Detector contract (`Span`: start, end, detector, confidence, value) + registry. `india.py` and `common.py` hold deterministic detectors with real validation. Detectors know nothing about laws. |
| `packs/*.yaml` | Rule packs = data. A rule maps a detector to a legal category, default action, threshold, reason and legal reference. `dpdp.yaml` is one pack; `secrets.yaml` another. GDPR/HIPAA packs are new YAML files, no code change. A test fails if core code names any pack. |
| `policy.py` | Per-app policy: packs + per-rule overrides (action, threshold, enabled). Compiled once into a detector -> rules lookup. Same detector in two packs: strictest action wins. |
| `inspect.py` | Runs only the detectors the policy needs, keeps findings above threshold, resolves overlaps (most confident, then longest), applies tokenise/redact. |
| `tokens.py` | `Vault`: per-request placeholder map, same value (ignoring spaces/hyphens/case) gets the same placeholder; never issues a placeholder already present in the input. `StreamRestorer`: restores placeholders split anywhere across stream chunks by holding back only a possible placeholder prefix. |
| `proxy/protocols.py` | Where text lives per wire protocol (request walkers, response walkers, stream transformers) for OpenAI chat completions and Anthropic messages, including tool calls (JSON-escaped restore inside arguments). |
| `proxy/sse.py` | Push-based SSE decoder/encoder; all events from one network read are forwarded as one write. |
| `proxy/upstream.py` | aiohttp client (see 6.2 for why not httpx). Maps network failures to 502/504. |
| `config.py` | Env settings + app registry (file, or inline YAML in `DPDPGATE_CONFIG_YAML`). Gateway keys stored as sha256; provider keys passthrough, Fernet-encrypted with `DPDPGATE_MASTER_KEY`, or from a named env var. |
| `store/` | Postgres mode (`DPDPGATE_DATABASE_URL`, extra `postgres`): `migrate.py` (numbered SQL files, `gw_schema_migrations`, advisory lock), `registry.py` (`PgRegistry`: same `lookup` as `Registry`, rebuilt off the request path when `gw_config_version` moves, atomic swap, bad rows skipped; tenant disabled + monthly quota via `admit`), `audit.py` (`PgAuditSink`: bounded queue, batch insert + `gw_usage` upsert from a thread). See [POSTGRES.md](POSTGRES.md). |
| `audit.py` | `AuditEvent` per request: tenant, app, protocol, model, decision, findings (rule, detector, category, action, confidence, path, HMAC, masked), response findings, upstream status, gateway ms, total ms. JSONL sink (file modes) or `store.audit.PgAuditSink` (Postgres mode). |
| `app.py` | FastAPI routes: `POST /v1/chat/completions`, `POST /v1/messages`, `GET /v1/models`, `POST /v1/dpdpgate/inspect` (dry run, [INSPECT.md](INSPECT.md)), `GET /healthz`. |

## 3. Detection

Deterministic (M1, done): Aadhaar (Verhoeff), PAN (holder-type char), GSTIN (state code + mod-36 checksum),
IFSC, UPI VPA (known PSP handles, context for unknown), Indian mobile (+91/0 prefixes, 5-5 grouping), email,
payment card (Luhn + IIN), bank account (9-18 digits, context required), vehicle registration (RTO state codes,
BH series), passport, voter ID (EPIC), ABHA number and ABHA address, secrets (known prefixes incl. Razorpay, entropy + context), passwords.

Confidence: validation sets a base; nearby context words ("aadhaar", "PAN", "passport", "A/c") raise it.
Weak formats (passport, voter ID: plain letter+digit shapes) score below the default threshold unless context is present.

ML detectors: person names ship (pack `names`, detector `ner.person`): GLiNER PII model, int8 ONNX on CPU
via onnxruntime (no torch), loaded from a local folder pinned by revision + sha256, telemetry off and no
network at runtime. Inspection runs in a worker thread when an ML detector is active; text over
`DPDPGATE_NER_MAX_CHARS` is refused (413), never skipped. Accuracy and latency: [NAMES.md](NAMES.md).
Planned: addresses, prompt-injection classifier, behind the same `Detector` contract.

## 4. Actions

| action | upstream sees | client sees | audit |
|---|---|---|---|
| allow | raw | raw | - |
| flag | raw | raw | finding recorded |
| tokenise | `[AADHAAR_1]` | real value restored (stream and non-stream, incl. tool args) | finding |
| redact | `[REDACTED:CARD]` | marker (not restorable) | finding |
| block | nothing | 403: rule id, pack, type, JSON path, reason, legal ref; never the value | finding |

Strictest action across findings is the request decision (`x-dpdpgate-decision` header).

## 5. Security posture

- No secrets in repo or config files: gateway keys hashed; provider keys either encrypted at rest (Fernet,
  master key from env) or read from a named env var backed by the platform secret store (`key_mode: env`).
  A configured env key that is missing fails startup rather than surfacing as upstream 401s.
- Audit never stores raw values: HMAC-SHA256 keyed by `DPDPGATE_AUDIT_HMAC_KEY` and scoped per tenant (a plain
  hash of a 12-digit Aadhaar is brute-forceable in minutes), plus masked form (last 4, as UIDAI masks).
- Request bodies and prompts are never logged. Block errors never echo the value.
- Body size limit (default 2 MB, streamed check), per-app rate limit, only allowlisted headers forwarded,
  no redirects followed upstream, no cookie jar.
- Container: base images pinned by digest, deps pinned by `uv.lock`, non-root uid 10001, read-only root FS,
  all capabilities dropped, no-new-privileges.
- Only synthetic data anywhere (`dpdpgate.fakes` generates checksum-valid fake IDs).

## 6. Performance

Budget: p95 added latency < 50 ms for the non-LLM-judge path. Measured: under 1.5 ms sequential and under
5 ms p95 at every tested load (see `docs/BENCHMARK.md`). Inspection itself is ~0.3 ms for a 1.7 KB prompt.

### 6.1 Design choices that keep it fast
Regex detectors with cheap validators, detectors limited to what the policy uses, one JSON parse/serialise,
per-network-read SSE batching, uvloop + httptools, aiohttp upstream pool.

### 6.2 Why aiohttp, not httpx, upstream
Reproduced in bench: with httpx 0.29 / httpcore 1.0.9, after a burst of 50 concurrent requests the gateway
collapsed to multi-second latency at 300 req/s. Cause: httpcore's pool rescans all connections with nested
list comprehensions on every request event (O(n^2)). Capping keep-alive hid it but a gateway needs many
long-lived upstream connections (each stream holds one for seconds). aiohttp's connector has no such scan;
after the switch, one worker holds 1000 req/s at +0.3 ms p95. httpx remains a dev dependency (tests, SDKs).

## 7. Deploy

- Self-host: `gateway/Dockerfile`, `deploy/docker-compose.yml` (gateway; `--profile demo` adds a mock LLM).
- Production guide: [DEPLOY.md](DEPLOY.md).
- Our demo instance (fake data only) runs on a PaaS from `.railway/railway.ts`; its config comes from
  `DPDPGATE_CONFIG_YAML` (hashes and env-var names only) and the provider key from an env var.
- Scale-out: in Postgres mode replicas share config, audit and the monthly quota through the
  database ([POSTGRES.md](POSTGRES.md)); the per-app rate limiter is still per process.

## 8. v1 plan

| milestone | scope | exit criteria |
|---|---|---|
| **M1 gateway core** (done) | OpenAI + Anthropic passthrough incl. streaming, deterministic Indian detectors + secrets, packs, policy overrides, tokenise/restore (incl. streaming + tool args), redact, block, audit JSONL, Docker, bench | 105 tests green incl. control tests and real-SDK e2e; p95 added < 50 ms |
| **M2 control plane** (Postgres mode done) | Done: Postgres mode in the gateway (gw_* tables for tenants, apps, gateway keys, encrypted provider keys, policies, audit, monthly usage; plain SQL migrations under an advisory lock; hot reload by polling a config version; tenant disable and monthly quota; batched audit sink), `POST /v1/dpdpgate/inspect`. The hosted product's control plane (users, admin API, UI) writes the gw_* tables. Open: shared rate limit, audit export CSV + PDF evidence report, fail-closed audit option | policy edit takes effect without restart (done, tested against Postgres); export reproduces a date range exactly |
| **M3 web UI** | React + Vite + TS: login (multi-tenant, roles), playground (paste fake PII, see redaction live, streaming), policy editor, audit dashboard, API key management | playwright e2e for each screen |
| **M4 ML detectors** (names done) | names/addresses NER on CPU (candidates: GLiNER small/multi, ai4bharat IndicNER, spaCy); build a synthetic Indian-name eval set (Hindi, Tamil, Bengali, Punjabi, Marathi names in English and native script); prompt-injection classifier on CPU (candidates: Prompt-Guard class, deberta-v3 injection models) via ONNX; document precision/recall and latency | published accuracy table; ML path p95 budget defined and met |
| **M5 demo + hardening** | Railway demo, provider matrix (Azure OpenAI deployments, Gemini OpenAI endpoint, Bedrock SigV4, vLLM, Ollama), self-host guide, threat model, load test on a Linux host | demo URL live; every provider in the matrix tested |
| later | MCP + A2A inspection, agent discovery, human Y/N approvals, LLM judge, GDPR/HIPAA packs | - |

## 9. Licensing and business model

Open core (decided 2026-12-07). Apache-2.0 core: gateway, all detectors including M4 ML
(names, addresses, injection), all packs, tokenise/redact/block, JSONL audit, CSV export,
single-tenant UI, Docker/Helm. `ee/` (source visible, license key): multi-tenant admin,
SSO/SAML/SCIM, RBAC, tamper-evident signed audit, DPO evidence PDF, retention, alerting,
cross-app dashboards. Rule: developer needs -> free; CISO/DPO/auditor needs -> paid.
Core never imports `ee/`. Revenue: hosted cloud (India region), managed deployment in the
customer's cloud (BYOC), enterprise license + support SLA. Contributions under DCO.

## 10. Known limits in M1

- Response inspection flags only (never rewrites or blocks model output).
- Images/files in prompts pass through uninspected (no OCR).
- OpenAI Responses API and legacy completions not proxied yet; Bedrock needs SigV4 (M5).
- Placeholders rely on the model copying `[LABEL_n]` verbatim; models do this reliably in practice, but
  paraphrased placeholders are not restored. M2 option: a short system hint telling the model to keep them.
- File modes: audit sink is a local JSONL file with a synchronous write per request. Postgres
  mode: audit is asynchronous and drops events (counted, logged) if the database is down long
  enough to fill its 10,000-event queue; no fail-closed option yet.
- Postgres mode: the per-app rate limit is per process; the monthly quota sees other replicas'
  requests one poll later, so a tenant can exceed it slightly.
- Name detection: romanised names only (native scripts not yet); about 0.4 ms per word on 4 CPU threads,
  so very long prompts (RAG) add hundreds of ms. See [NAMES.md](NAMES.md).
