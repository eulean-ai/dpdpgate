# Inspect API

`POST /v1/dpdpgate/inspect` runs an app's policy on one text and returns what the gateway would
do with it. No model is called. Use it to test a policy, to preview redaction in a UI, or to
check text that does not go to an LLM. Available in every mode (config file, quickstart,
Postgres).

```bash
curl -s http://localhost:8080/v1/dpdpgate/inspect \
  -H "x-dpdpgate-key: $DPDPGATE_KEY" \
  -d '{"text": "My PAN is KEMPU0181L"}'
```

```json
{"request_id": "c91cae3249b14e058d7589b22f377f0a", "decision": "tokenise",
 "redacted": "My PAN is [PAN_1]",
 "findings": [{"rule_id": "dpdp.pan", "category": "government_id", "action": "tokenise",
               "confidence": 0.98, "masked": "XXXXXX181L", "start": 10, "end": 20}]}
```

(`KEMPU0181L` is a fake PAN from `dpdpgate.fakes`.)

- **Auth**: the app's gateway key in `x-dpdpgate-key`, or as `Authorization: Bearer dpg_...`.
- **Body**: `{"text": "..."}`. `DPDPGATE_MAX_BODY_BYTES` applies; the app's rate limit and, in
  Postgres mode, the tenant checks apply as for any request.
- **`decision`**: the strictest action across findings: `allow`, `flag`, `tokenise`, `redact`
  or `block`.
- **`redacted`**: exactly the text the model would receive, made by the same code as the proxy
  routes: tokenised values become `[LABEL_n]`, redacted ones `[REDACTED:LABEL]`.
- **`findings`**: sorted by `start`; `start` and `end` are character offsets in the input text.
  Values appear only masked (last 4 characters).
- **Block** is a dry run: still 200, with `"decision": "block"`. The proxy routes would refuse
  the request; `redacted` shows the other findings applied and the blocked spans unchanged.
- **Audit**: one event with `protocol: "inspect"`, `model: null`; counts as a request for usage.

Errors use the OpenAI error shape: 400 (`invalid_request_error`, body is not
`{"text": string}`), 401, 403 (disabled organisation), 413, 429.
