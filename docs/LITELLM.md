# DPDP Gate inside the LiteLLM proxy

If you already run the [LiteLLM proxy](https://docs.litellm.ai/docs/simple_proxy), you can add
DPDP Gate's detection to it as a guardrail, so there is no second proxy to run. The guardrail
runs in the LiteLLM process and makes no network calls. It uses the same detectors, rule packs,
extensions and placeholders as the gateway, and writes the same hash-only audit records.

What happens to a `/chat/completions` request:

1. **Before the model call** (`pre_call`): every message text and tool-call argument is
   scanned. Values are tokenised (`[AADHAAR_1]`) or redacted per policy. If any value matches a
   `block` rule, the request is refused with HTTP 403. The error names the rule, type and
   message path, never the value.
2. **After the model call** (`post_call`): placeholders in the answer are replaced by the real
   values. This works for normal and streamed answers, including tool-call arguments, and a
   placeholder split across stream chunks is still restored. The answer is also scanned for
   personal data the model generated (audit only). One audit event is written per request.

## Install

The guardrail is in the `litellm` extra. Install it in the same Python environment as the
proxy, for example in your own image built on LiteLLM's:

```dockerfile
# Pin LiteLLM's image by digest, not by tag (see "Supply chain" below)
FROM ghcr.io/berriai/litellm@sha256:<digest of the release you reviewed>
RUN pip install --no-cache-dir 'dpdpgate[litellm]==<version>'
```

The extra pins `litellm==1.108.24`. That is the core package only, because the proxy
image already brings `litellm[proxy]`. DPDP Gate is tested with LiteLLM 1.108.24 (the 1.108 LTS
line). Its pins resolve together with `litellm[proxy]==1.108.24`.

## Configure

`config.yaml`:

```yaml
guardrails:
  - guardrail_name: dpdpgate
    litellm_params:
      guardrail: dpdpgate.integrations.litellm.DpdpGateGuardrail
      mode: [pre_call, post_call]   # post_call puts real values back; needed for tokenise
      default_on: true              # every request; otherwise clients can simply leave it out
      # All optional:
      # packs: [dpdp, secrets]      # default: every loaded pack
      # overrides:                  # same shape as the gateway's policy overrides
      #   dpdp.mobile: {action: redact}
      # extension_dirs: [/etc/dpdpgate/extensions]
      # tenant: acme                # scopes the audit hashes
      # audit_log_path: /var/log/dpdpgate/audit.jsonl   # default: stdout
```

Environment:

| Variable | Needed | What |
|---|---|---|
| `DPDPGATE_AUDIT_HMAC_KEY` | yes | At least 32 random characters. Keys the value hashes in audit records. |
| `DPDPGATE_AUDIT_LOG_PATH` | no | JSONL audit file (or `audit_log_path`). Default: stdout. |
| `DPDPGATE_NER_MODEL_DIR` | no | Person-name model folder ([NAMES.md](NAMES.md)); needs the `ner` extra too. |

Settings that take a secret also accept LiteLLM's `os.environ/NAME` form. The guardrail checks
its settings when the proxy starts and refuses to start if there is no audit key, if a pack is
unknown, or if the policy tokenises but `mode` lacks `post_call`.

Try it with fake data only. `ABCPE1234F` is a made-up PAN, and
`dpdpgate ext checkdigit verhoeff 23456789012` makes a valid fake Aadhaar:

```bash
curl -s localhost:4000/v1/chat/completions -H "Authorization: Bearer $LITELLM_KEY" \
  -H 'content-type: application/json' \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Repeat: PAN ABCPE1234F"}]}'
```

The provider receives `[PAN_1]`, and the answer you get back has the real value restored.

## Limits: what the full gateway does that this does not

- **Chat completions only.** The guardrail inspects `/chat/completions` (`completion` and
  `acompletion` call types). Every other call type it is asked to run on (embeddings, text
  completions, `/v1/messages`, `/v1/responses`, images, audio, MCP and so on) is refused with
  HTTP 400. The guardrail fails closed so that nothing passes through unscanned. To let those
  requests through uninspected, set `allow_uninspected_call_types: true`. For Anthropic
  `/v1/messages` traffic, use the gateway, which inspects that protocol natively.
- **LiteLLM sees the raw request first.** The guardrail runs after LiteLLM has parsed the
  request. Anything LiteLLM records before guardrails run, such as the original request body in
  spend logs or in a logging callback like Langfuse, can hold the raw values. Review your LiteLLM
  logging: keep `general_settings.store_prompts_in_spend_logs` off (the default), set
  `litellm_settings.turn_off_message_logging: true`, or only use callbacks you would trust with
  the raw data. The gateway, by contrast, is the first thing that sees the request.
- **Per-app keys and policies.** The gateway gives each app its own key, policy and upstream
  keys. Here, one policy applies to every request that runs the guardrail. LiteLLM's per-key and
  per-team guardrail settings decide which requests run it.
- **Custom (free-text) tool calls.** Placeholders in OpenAI "custom" tool-call input are left
  as placeholders, not restored. They never carry the raw value.
- **Restoring needs the same process.** The value map for a request is kept in memory between
  `pre_call` and `post_call`: bounded (`max_pending`, default 10,000) and dropped after
  `vault_ttl_s` (default 900 s). LiteLLM runs both hooks in the worker that handled the request,
  so this holds with several workers. A request whose answer never arrives is audited as
  `post_call_not_seen`. The request carries a random reference to its value map in LiteLLM's
  request metadata. The reference holds no value, and the guardrail discards any reference a
  client sends. LiteLLM's `litellm_call_id` is not used for this, because clients can set it.
- **Block errors** come back with LiteLLM's error shape:
  `{"error": {"message": "Blocked by DPDP Gate policy. Rule ...", "type": "permission_error", "code": "403"}}`.

## Supply chain

Two LiteLLM releases on PyPI were compromised in 2026: 1.82.7 and 1.82.8 in March, and 1.107.0
in October (the October release also shipped in LiteLLM's Docker images). Both delivered
credential stealers that ran when Python started. PyPI removed them within hours. The extra
pins 1.108.24, a 1.108 LTS release published after both incidents, and `uv.lock` records its
wheel hashes. Before you raise the pin, let a new release age for a few days and check
LiteLLM's security advisories. Pin LiteLLM's Docker image by digest, never by a moving tag such
as `main-stable`.

`litellm[proxy]==1.108.24` also installs `orjson`, which currently has unfixed advisories
(PYSEC-2026-4403 to 4406). That affects the LiteLLM proxy itself, not DPDP Gate's code. LiteLLM
replaced orjson with meteorjson in 1.108.30. Weigh moving to that release once it has aged.
