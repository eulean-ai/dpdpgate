<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-mark-dark.svg">
    <img src="docs/assets/logo-mark.svg" alt="" width="72" height="72">
  </picture>
</p>

<h1 align="center">DPDP Gate</h1>

<p align="center">
  <b>Use any LLM without handing it your customers' Aadhaar numbers.</b><br>
  An open source gateway that sits between your app and the model. It replaces Indian personal
  data with placeholders before the prompt leaves your network, and puts the real values back in
  the answer.
  <br><br>
  <a href="docs/README.md">Docs</a> ·
  <a href="docs/DEPLOY.md">Deploy</a> ·
  <a href="https://github.com/eulean-ai/dpdpgate/issues">Issues</a> ·
  <a href="mailto:contact@euleanai.com">Contact</a>
</p>

<p align="center">
  <img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-17223b?style=for-the-badge">
  <img alt="Status: early, v0.1" src="https://img.shields.io/badge/status-early%2C%20v0.1-5b3e9e?style=for-the-badge">
</p>

## What it does

Your app sends (every identifier in this repo is fake):

```text
Customer Neha (Aadhaar 3588 1399 8697, PAN RXYPY7973A) says her refund to neha556@okaxis failed.
```

The model receives:

```text
Customer [PERSON_1] (Aadhaar [AADHAAR_1], PAN [PAN_1]) says her refund to [UPI_1] failed.
```

Your user gets the model's answer with the real values back, streamed or not. API keys and other
credentials in a prompt stop the request instead. Every decision goes to an audit log that never
contains the personal data itself. You keep your own model provider and your own API key.

Already using LLMs? `dpdpgate scan-logs` scans your exported LLM logs and reports how much
personal data already went out, without ever printing it: [docs/SCAN-LOGS.md](docs/SCAN-LOGS.md).

## Why it matters: the DPDP Act

India's [Digital Personal Data Protection Act, 2023](https://egazette.gov.in/WriteReadData/2023/248045.pdf)
covers every company that handles personal data of people in India, of any size. Its
[Rules](https://www.meity.gov.in/static/uploads/2025/11/53450e6e5dc0bfa85ebd78686cadad39.pdf)
were notified in November 2025, and most duties apply from around May 2027. For AI this means:

- **Sending data to a model provider does not move the responsibility.** Your company stays
  accountable for what the provider does with it (section 8(1)).
- **Use only the data the purpose needs**, and protect it with reasonable security safeguards
  (sections 4 to 8).
- **Breaches must be reported** to the Data Protection Board and to every affected person
  (section 8(6)).
- **Penalties go up to ₹250 crore** per breach for failing to take security safeguards, and up
  to ₹200 crore for not reporting a breach (the Schedule).

DPDP Gate is one such safeguard: the model never sees the identifiers, and the audit log is your
evidence. It is not compliance by itself. Plain-language guide, with the official texts:
[docs/DPDP.md](docs/DPDP.md). Also see [what it does not cover](#what-it-does-not-cover).

## Try it in two minutes

**1. See what it catches.** No keys needed, and nothing leaves your machine:

```bash
docker run --rm ghcr.io/eulean-ai/dpdpgate dpdpgate scan \
  --text "Refund for Neha, PAN RXYPY7973A, mobile 98200 12345, UPI neha556@okaxis"
```

```text
tokenise  dpdp.pan     'RXYPY7973A'
tokenise  dpdp.mobile  '98200 12345'
tokenise  dpdp.upi     'neha556@okaxis'
decision: tokenise
model sees: Refund for Neha, PAN [PAN_1], mobile [PHONE_1], UPI [UPI_1]
```

Names need the optional ML model: use the `ghcr.io/eulean-ai/dpdpgate:ner` image (about 900 MB
instead of 300 MB) and "Neha" becomes `[PERSON_1]` too.

**2. Put it in front of your app:**

```bash
docker run --rm -p 127.0.0.1:8080:8080 -e DPDPGATE_QUICKSTART=1 ghcr.io/eulean-ai/dpdpgate
```

It prints a gateway key (`dpg_...`), a new one on every start; to keep one, pass
`-e DPDPGATE_QUICKSTART_KEY=dpg_<at least 32 random characters>`. Your app keeps its own OpenAI
or Anthropic key. Change the base URL and add one header:

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://localhost:8080/v1",               # was https://api.openai.com/v1
    default_headers={"x-dpdpgate-key": "dpg_..."},     # from the gateway's log
)                                                      # OPENAI_API_KEY works as before
```

```python
from anthropic import Anthropic

client = Anthropic(base_url="http://localhost:8080", default_headers={"x-dpdpgate-key": "dpg_..."})
```

Quickstart is for trying it out. For production (a key and a policy per app, provider keys held
by the gateway, audit to a file) follow [DEPLOY.md](docs/DEPLOY.md).

Already run the LiteLLM proxy? Add DPDP Gate to it as a guardrail instead of running a
second proxy: [docs/LITELLM.md](docs/LITELLM.md).

Or ask your coding agent:

```text
Put DPDP Gate (github.com/eulean-ai/dpdpgate) in front of this app's LLM calls. Follow its
README quickstart, then docs/DEPLOY.md. Use only fake personal data when testing.
```

## What it detects

| Data | Default action | How it is checked |
|---|---|---|
| Aadhaar | placeholder | 12 digits with a valid check digit |
| PAN / GSTIN | placeholder / flag | format and holder type; GSTIN checksum |
| Mobile, email, UPI ID | placeholder | Indian number formats; known UPI handles |
| Bank account / IFSC | placeholder / flag | account numbers only near words like "A/c" |
| Payment card | removed | card check digit (Luhn) and issuer range |
| Passport, voter ID, vehicle number | placeholder | format, plus nearby words for weak formats |
| ABHA health ID number and address (name@abdm) | placeholder | 2-4-4-4 grouping or nearby words (no public check digit); address by domain |
| API keys / passwords | request stopped / removed | known key formats, randomness, nearby words |
| Person names (optional) | placeholder | local ML model on your CPU ([accuracy](docs/NAMES.md)) |
| Your own IDs: customer number, patient ID... | you choose | an [extension](docs/EXTENSIONS.md), a folder of YAML your coding agent can write and test |

**placeholder**: the model sees `[AADHAAR_1]`, your user sees the real value. **removed**:
replaced for good. **request stopped**: refused with a 403. **flag**: sent, and logged.

## Set the policy per app

In the gateway's config file ([DEPLOY.md](docs/DEPLOY.md); quickstart uses every rule set with
default actions), each app gets its own policy:

```yaml
policy:
  packs: [dpdp, secrets, names]             # the rule sets above
  overrides:
    dpdp.aadhaar: { action: block }         # this app must never send Aadhaar at all
    dpdp.ifsc: { enabled: false }
```

To see what a policy does to a text without calling a model, send it to
`POST /v1/dpdpgate/inspect` ([INSPECT.md](docs/INSPECT.md)). Apps and policies can also live in
Postgres and change without a restart ([POSTGRES.md](docs/POSTGRES.md)).

## What a stopped request looks like

```json
{
  "error": {
    "type": "policy_violation",
    "message": "Blocked by DPDP Gate policy. Rule 'secrets.api_key' (pack 'secrets') found SECRET in messages[0].content. Why: A credential in a prompt leaks to the model provider and its logs. ..."
  },
  "dpdpgate": {"blocked": true, "rules": [{"rule_id": "secrets.api_key", "type": "SECRET", "path": "messages[0].content"}]}
}
```

It names the rule and where it matched, never the value. The audit record keeps only a masked
value (`XXXXXXXXXXXXXXXXMNOP`) and a keyed hash.

## Models and providers

Chat Completions on any OpenAI-compatible API (`/v1/chat/completions`, with streaming and tool
calls) and the Anthropic Messages API (`/v1/messages`). Not yet: the OpenAI Responses API,
embeddings, legacy completions, AWS Bedrock.

Tested against the live API: Anthropic. Tested with the official OpenAI and Anthropic SDKs
against a mock server: both, including streaming. Same API, not yet tested by us: OpenAI live,
Azure OpenAI, Gemini's OpenAI-compatible endpoint, vLLM, Ollama.

## Speed

The standard checks add under 1.5 ms at p95, and under 5 ms at p95 up to 1,000 requests per
second, measured on one laptop against a mock provider; Linux server numbers are next
([benchmark](docs/BENCHMARK.md)). Name detection adds about 13 ms for a short message and grows
with length ([details](docs/NAMES.md#speed)).

## How it compares

[Microsoft Presidio](https://github.com/microsoft/presidio) is an open source toolkit for finding
personal data, with some Indian recognisers you can switch on; you build the LLM plumbing around
it. DPDP Gate is the finished gateway: change a base URL, and Indian identifiers, putting real
values back in streamed answers, per-app policies and the audit log work from the start.
Commercial AI privacy gateways exist too; DPDP Gate is open source, so you can read and run all of
it yourself. Details, with sources: [docs/COMPARISON.md](docs/COMPARISON.md).

## What it does not cover

This is v0.1: new, and not yet reviewed by a third party. Know what passes through:

- **Data it does not detect:** addresses, dates of birth, balances and other free-text details;
  bank account numbers without a nearby word like "A/c"; names in Indian scripts (Devanagari,
  Tamil...). Images and files in prompts are not inspected.
- **Placeholders** are restored when the model copies them exactly (`[PAN_1]`), which current
  models do; a paraphrased placeholder stays a placeholder in the answer.
- **Model answers** are checked and logged, not changed.
- **Compliance:** the rest of each prompt still goes to your model provider, possibly abroad.
  Consent, purpose limits, cross-border transfer (DPDP Act section 16) and sector rules such as
  RBI's outsourcing and data-localisation directions remain your responsibility.
- **Operations:** no admin UI; with a config file, config is read at start (use
  [Postgres mode](docs/POSTGRES.md) to reload without restart). If the audit log cannot be
  written the request still completes (logged as an error). Roadmap in
  [ARCHITECTURE.md](docs/ARCHITECTURE.md#8-v1-plan).

## Ways to run it

| | |
|---|---|
| **Self-host** (free) | In your own network; personal data never touches us. [DEPLOY.md](docs/DEPLOY.md); apps, policies and audit in your Postgres: [POSTGRES.md](docs/POSTGRES.md) |
| **Cloud** (waitlist) | Hosted by Eulean AI in an Indian region. [Join](mailto:contact@euleanai.com?subject=DPDP%20Gate%20cloud%20waitlist) |
| **Managed in your network** | We run and support it in your cloud account, with an SLA. [Talk to us](mailto:contact@euleanai.com?subject=DPDP%20Gate%20managed%20deployment) |

## Develop

```bash
cd gateway
uv sync --all-extras
uv run pytest                          # tests
uv run ruff check . && uv run mypy     # lint, strict types
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) (fake data only, commits signed off), and
[AGENTS.md](AGENTS.md) if a coding agent does the work. New detectors and rule packs are the most
useful contributions.

## Open source and paid

Everything here is Apache-2.0, including every detector and rule pack, ML ones too. Paid features
for security teams and DPOs (SSO, roles, signed audit, evidence reports) will live in `ee/` under
a separate licence; none exist yet ([ee/README.md](ee/README.md)).

Security issues: security@euleanai.com, not public issues ([SECURITY.md](SECURITY.md)).
Licence: [Apache-2.0](LICENSE). Built by Eulean AI Pvt Ltd, India ([contact@euleanai.com](mailto:contact@euleanai.com)).
