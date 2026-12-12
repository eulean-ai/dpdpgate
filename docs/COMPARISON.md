# How DPDP Gate compares

Checked against each project's own code, docs or website on 8 December 2026. Products change:
if something here is out of date, please open an issue and we will fix it.

## Microsoft Presidio

[Presidio](https://github.com/microsoft/presidio) is a well-known open source (MIT) toolkit for
finding and anonymising personal data in text. It is good, and it already knows some Indian
identifiers: it ships recognisers for Aadhaar (with the Verhoeff check digit), PAN, GSTIN,
passport, vehicle registration and voter ID, switched off by default
([default_recognizers.yaml](https://github.com/microsoft/presidio/blob/main/presidio-analyzer/presidio_analyzer/conf/default_recognizers.yaml)).

The difference is what you get on day one:

| | Presidio | DPDP Gate |
|---|---|---|
| What it is | a library and services you build into your own code | a ready gateway: change your app's base URL |
| LLM traffic | you write the code that intercepts each call | OpenAI-compatible and Anthropic APIs, streaming and tool calls |
| Real values back in the answer | you write it | built in, including streamed answers |
| Indian identifiers | six recognisers, opt-in | on by default: also UPI IDs, IFSC, Indian mobile numbers, bank accounts near a keyword, with tests for near misses |
| Names | spaCy model | ML model measured on Indian names ([NAMES.md](NAMES.md)) |
| DPDP | none | rules grouped by DPDP category, per-app policies, an audit log without the personal data |
| Licence | MIT | Apache-2.0 |

Both are open source and auditable. If your team already uses Presidio and wants to build its own
pipeline, it is a fine choice. DPDP Gate is for teams that want the finished gateway for Indian data.

## LLM gateways with PII plugins

- **[LiteLLM](https://github.com/BerriAI/litellm)** (MIT, with a separately licensed enterprise
  folder) can mask PII through Presidio: you run Presidio's analyzer and anonymizer containers
  next to it, and with `output_parse_pii` it puts the original values back in responses
  ([docs](https://docs.litellm.ai/docs/proxy/guardrails/pii_masking_v2)). Its Indian coverage is
  whatever you enable in Presidio.
- **[Portkey's gateway](https://github.com/Portkey-AI/gateway)** (MIT) lists PII redaction under its
  enterprise version in its README.

If you already run one of these for routing, budgets or logging, you can keep it and put DPDP Gate
in front of it, or behind it, for the Indian data protection.

## Other open source privacy proxies

Checked on 12 December 2026.

- **[MaskFlow](https://github.com/maskflow/maskflow)** (MIT) is the closest to DPDP Gate: an SDK
  and an OpenAI/Anthropic-compatible gateway for Indian personal data, with check digits,
  reversible placeholders and streaming. It also has things we do not have yet: `maskflow scan`
  for logs that were already sent to an LLM, a code audit, and ABHA health IDs. Names and addresses
  come from a general spaCy model. If you are choosing between the two, try both on your own
  (fake) data.
- **[PasteGuard](https://github.com/sgasser/pasteguard)** (Apache-2.0) is a local privacy proxy
  with a browser extension and a mode for coding agents. It is general-purpose rather than
  India-specific.
- **[LLM Guard](https://github.com/protectai/llm-guard)** (MIT) had anonymise and restore
  scanners built on Presidio. The repository was archived in July 2026.
- **[NeMo Guardrails](https://github.com/NVIDIA-NeMo/Guardrails)** and
  **[Guardrails AI](https://github.com/guardrails-ai/guardrails)** can detect and mask PII
  (through Presidio or GLiNER), but do not put the real values back in the answer, and have no
  Indian validators of their own.

What DPDP Gate adds across these: an Indian-name model measured on Indian names
([NAMES.md](NAMES.md)), policy packs that map each rule to the DPDP Act, per-app policies, and an
audit log that proves what was removed without storing it.

## Commercial privacy products

- **[Protecto](https://protecto.ai/)** is a commercial AI privacy gateway and vault that can run in
  your own environment, including air-gapped.
- **[Nightfall](https://nightfall.ai/)** is a commercial data protection platform whose AI security
  products inspect prompts and responses.

Their websites do not mention Aadhaar, PAN or the DPDP Act; ask them about Indian coverage.
Against products like these, DPDP Gate's difference is that it is open source: your security team
can read every line that touches customer data, run it entirely inside your network, and is not
locked in. The paid parts (admin console, managed cloud, support) are optional.
