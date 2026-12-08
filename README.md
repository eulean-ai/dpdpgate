<h1 align="center">DPDP Gate</h1>

<p align="center">
  <b>Use any LLM without handing it your customers' Aadhaar numbers.</b><br>
  Open source AI gateway that swaps Indian personal data for placeholders before prompts reach
  OpenAI, Anthropic or any compatible model, and restores the real values in the answer.
  An open source alternative to Protecto, and an India-ready alternative to LiteLLM + Presidio guardrails.
  <br><br>
  <a href="https://euleanai.com">Website</a> ·
  <a href="docs/ARCHITECTURE.md">Docs</a> ·
  <a href="https://github.com/eulean-ai/dpdpgate/issues">Issues</a> ·
  <a href="mailto:contact@euleanai.com">Contact</a>
</p>

<p align="center">
  <img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-17223b?style=for-the-badge">
  <img alt="Added latency p95 under 5 ms" src="https://img.shields.io/badge/added%20latency-p95%20%3C%205%20ms-5b3e9e?style=for-the-badge">
</p>

## What it does

Your app sends:

```text
Customer Neha (Aadhaar 3588 1399 8697, PAN RXYPY7973A) says her refund to neha556@okaxis failed.
```

The model receives:

```text
Customer Neha (Aadhaar [AADHAAR_1], PAN [PAN_1]) says her refund to [UPI_1] failed.
```

Your user gets the model's answer with the real values put back, streamed or not.
Credentials in prompts (AWS, OpenAI, Anthropic, Razorpay keys...) are blocked with a 403 that names the
rule and the location, never the value. Every decision is audited with masked values and keyed hashes,
never raw personal data. You keep your own model and your own key.

(All identifiers in this repo are synthetic.)

## Features

- **Drop-in**: OpenAI-compatible `POST /v1/chat/completions` and Anthropic-native `POST /v1/messages`, streaming included. Change the base URL, nothing else.
- **Validated Indian detectors**: Aadhaar (Verhoeff), PAN (holder type), GSTIN (mod-36 checksum), UPI, IFSC, mobile, card (Luhn), bank account, passport, voter ID, vehicle registration, email, API keys, passwords.
- **Person names**: opt-in local ML model on CPU (no data leaves the gateway, no GPU), tuned and benchmarked on Indian names ([details](docs/NAMES.md)). Free like the rest.
- **Extensions**: add your bank's or hospital's own identifiers and rules as a folder of YAML, written and tested by your coding agent ([guide](docs/EXTENSIONS.md)).
- **Your policy**: allow, flag, tokenise and restore, redact or block, per app, with per-rule overrides.
- **Rule packs are data**: DPDP is one YAML pack, secrets another. Add GDPR or HIPAA without code changes.
- **Restore everywhere**: placeholders come back in streamed replies and inside tool-call arguments.
- **Fast**: under 1.5 ms added per request at p95, under 5 ms at p95 up to 1,000 req/s ([benchmark](docs/BENCHMARK.md)).
- **Secure by default**: gateway keys hashed, provider keys encrypted at rest, rate and size limits, non-root read-only container, pinned dependencies.

## Getting started

| Option | For |
|---|---|
| **Self-host** (free, below) | Run it in your own network. Personal data never touches us. |
| **Cloud** (waitlist) | Hosted by Eulean AI in an Indian region. [Join](mailto:contact@euleanai.com?subject=DPDP%20Gate%20cloud%20waitlist) |
| **Managed in your network** | We run and support it inside your cloud account, with an SLA. [Talk to us](mailto:contact@euleanai.com?subject=DPDP%20Gate%20managed%20deployment) |

### Ask your coding agent

```text
Put DPDP Gate (github.com/eulean-ai/dpdpgate) in front of this app's LLM calls:
run the gateway with Docker, then change the OpenAI/Anthropic client base URL to it.
Use only fake personal data when testing.
```

### Use it from your app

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

## Open source vs paid

Everything is Apache-2.0, including every detector (ML ones too) and every rule pack, except `ee/`
directories. Those hold features for security teams and DPOs (SSO/SCIM, roles, signed audit,
DPO evidence reports) and need a licence key. See [ee/README.md](ee/README.md).

## Contributing

New detectors and rule packs are the most useful contributions. Read [CONTRIBUTING.md](CONTRIBUTING.md)
(commits need a DCO sign-off; fake data only).

## Security

Report vulnerabilities to security@euleanai.com, not in public issues. See [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE), except `ee/` directories ([ee/LICENSE](ee/LICENSE)). Copyright Eulean AI Pvt Ltd.
