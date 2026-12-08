# DPDP Gate

AI data-protection gateway for Indian companies. An Eulean AI product.

Point your app's LLM base URL at DPDP Gate. Every prompt and response is inspected for Indian personal
data and secrets, then allowed, flagged, tokenised (and restored in the answer), redacted or blocked per
policy. Every decision is audited without storing raw personal data. You keep your own model and key.

- OpenAI-compatible `POST /v1/chat/completions` (+ `GET /v1/models`) and Anthropic-native `POST /v1/messages`, streaming included
- Validated detectors: Aadhaar (Verhoeff), PAN, GSTIN (checksum), IFSC, UPI, mobile, email, card (Luhn), bank account, vehicle reg, passport, voter ID, API keys/secrets, passwords
- Rule packs are data (`dpdp`, `secrets`); policy per app with per-rule overrides
- Person names (opt-in, pack `names`): local ML model on CPU, no data leaves the gateway; see [docs/NAMES.md](docs/NAMES.md)
- Extensions: add your own identifiers and rules as a folder of YAML, written and tested by an AI agent or a person; see [docs/EXTENSIONS.md](docs/EXTENSIONS.md)
- Added latency: **p95 under 1.5 ms sequential, under 5 ms p95 at every tested load (budget 50 ms)**; see [docs/BENCHMARK.md](docs/BENCHMARK.md)

Design and roadmap: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Use it from an app

```python
from openai import OpenAI
client = OpenAI(base_url="https://<gate>/v1", api_key="<provider key>",
                default_headers={"x-dpdpgate-key": "dpg_..."})       # passthrough mode
# or stored-key mode: OpenAI(base_url="https://<gate>/v1", api_key="dpg_...")

from anthropic import Anthropic
client = Anthropic(base_url="https://<gate>", api_key="dpg_...")      # stored-key mode
```

Blocked requests return 403 with the rule, pack, data type, JSON path and reason (never the value).

## Develop

```bash
cd gateway
uv sync
uv run pytest                         # 134 tests: detectors, streaming restore, controls, real-SDK e2e
uv run ruff check . && uv run mypy    # lint + strict types
uv run python bench/latency.py        # latency benchmark
```

Run locally against your own config:

```bash
uv run dpdpgate new-key               # gateway key + sha256 for the config
uv run dpdpgate new-master-key        # DPDPGATE_MASTER_KEY (encrypts stored provider keys)
cp config/gateway.example.yaml config/gateway.yaml   # edit; config/*.yaml is gitignored
DPDPGATE_AUDIT_HMAC_KEY=... DPDPGATE_CONFIG_PATH=config/gateway.yaml uv run dpdpgate serve
```

## Self-host

`gateway/Dockerfile` (non-root, read-only FS, digest-pinned) and `deploy/docker-compose.yml`.
Railway demo infra in `.railway/railway.ts` (`npm ci && railway config plan`).

Only synthetic personal data is used anywhere in this repo (`dpdpgate.fakes`).

## License

Open core. Everything is [Apache-2.0](LICENSE) (including all detectors, ML ones too, and
all rule packs) except `ee/` directories, which hold enterprise features (SSO, RBAC,
signed audit, DPO evidence reports) under [ee/LICENSE](ee/LICENSE).
Eulean AI offers a hosted cloud, managed deployment in your network, and support.
See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
