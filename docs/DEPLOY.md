# Deploying DPDP Gate

Quickstart (`DPDPGATE_QUICKSTART=1`) is for trying it. For anything real, use a config file:
it gives each app its own gateway key, its own policy and, optionally, a provider key the app
never sees. The steps below use files from this repository:
`git clone https://github.com/eulean-ai/dpdpgate && cd dpdpgate`.

The CLI without Docker:
`uv tool install "dpdpgate @ git+https://github.com/eulean-ai/dpdpgate#subdirectory=gateway"`
(`dpdpgate[ner] @ ...` for names), then `dpdpgate --help`.

## 1. Generate secrets

```bash
docker run --rm ghcr.io/eulean-ai/dpdpgate dpdpgate new-key          # one per app
docker run --rm ghcr.io/eulean-ai/dpdpgate dpdpgate new-master-key   # only for stored provider keys
python3 -c "import secrets; print(secrets.token_urlsafe(48))"         # audit HMAC key
```

`new-key` prints the key (give it to the app, shown once) and its sha256 (goes in the config).
The gateway stores only the hash.

## 2. Write the config

```yaml
# /etc/dpdpgate/gateway.yaml
apps:
  - id: support-bot
    tenant: acme-bank
    key_sha256: "<sha256 from new-key>"
    upstreams:
      openai:
        base_url: https://api.openai.com/v1
        key_mode: passthrough        # the app sends its own provider key
      anthropic:
        base_url: https://api.anthropic.com
        key_mode: env                # the gateway holds the key; the app never sees it
        key_env: ANTHROPIC_API_KEY
    policy:
      packs: [dpdp, secrets]         # add names, or your extension's pack
      overrides:
        dpdp.aadhaar: { action: block }   # this app must never send Aadhaar, even as a placeholder
        dpdp.ifsc: { enabled: false }
```

Provider key modes:

| key_mode | The provider key lives | App authenticates with |
|---|---|---|
| `passthrough` | in the app, as today | its provider key, plus header `x-dpdpgate-key: dpg_...` |
| `env` | in an env var of the gateway (PaaS secret store) | `api_key="dpg_..."` only |
| `stored` | in the config, encrypted with `DPDPGATE_MASTER_KEY` (`dpdpgate encrypt-key`) | `api_key="dpg_..."` only |

Rule ids for overrides (and each rule's default action): `dpdpgate ext list`. Full example: `gateway/config/gateway.example.yaml`.

## 3. Run it

```bash
cp gateway/.env.example deploy/.env           # fill in DPDPGATE_AUDIT_HMAC_KEY (+ MASTER_KEY)
cp your-gateway.yaml deploy/config/gateway.yaml
docker compose -f deploy/docker-compose.yml up -d
```

The compose file runs the container read-only, non-root, with all capabilities dropped, and
binds to 127.0.0.1: put your own TLS proxy or load balancer in front. Health: `GET /healthz`.

Images, for amd64 and arm64, with an SBOM and build provenance attached:

| Tag | |
|---|---|
| `ghcr.io/eulean-ai/dpdpgate:latest`, `:<version>` | core |
| `ghcr.io/eulean-ai/dpdpgate:ner`, `:<version>-ner` | core plus the name model |
| `:main`, `:main-ner` | latest main branch, for testing |

Pin a version in production with `DPDPGATE_IMAGE` (see the top of the compose file).

Extensions: mount the folder and point the gateway at it, e.g. add
`- ./extensions:/etc/dpdpgate/extensions:ro` to the compose volumes and set
`DPDPGATE_EXTENSION_DIRS='["/etc/dpdpgate/extensions"]'`.

## Availability

The gateway keeps no state between requests (placeholder values live in memory for one request
only and are never written anywhere), so run two or more containers behind your load balancer for
failover. If every gateway is down, your app's LLM calls fail; they never bypass the gateway
unless your app is coded to. Rate limits are counted per process today.

## Settings

| Env var | Default | |
|---|---|---|
| `DPDPGATE_CONFIG_PATH` | `config/gateway.yaml` | config file |
| `DPDPGATE_CONFIG_YAML` | - | the whole config inline (PaaS); wins over the path |
| `DPDPGATE_AUDIT_HMAC_KEY` | required | keys the value hashes in audit records (32+ chars) |
| `DPDPGATE_AUDIT_LOG_PATH` | stdout | JSONL audit file |
| `DPDPGATE_MASTER_KEY` | - | Fernet key, needed only for `key_mode: stored` |
| `DPDPGATE_MAX_BODY_BYTES` | 2000000 | larger requests get 413 |
| `DPDPGATE_RATE_LIMIT_RPM` | 600 | per app, per worker process |
| `DPDPGATE_EXTENSION_DIRS` | `[]` | JSON list of extension folders ([EXTENSIONS.md](EXTENSIONS.md)) |
| `DPDPGATE_NER_MODEL_DIR` | - | name model folder; set in the `-ner` image ([NAMES.md](NAMES.md)) |
| `DPDPGATE_NER_THREADS` / `DPDPGATE_NER_MAX_CHARS` | 2 / 20000 | name model CPU threads; longer messages get 413 |
| `DPDPGATE_DATABASE_URL` | - | Postgres mode instead of a config file ([POSTGRES.md](POSTGRES.md)) |
| `DPDPGATE_DB_POLL_SECONDS` | 2 | Postgres mode: how often config changes are picked up |
| `WORKERS` / `PORT` | 1 / 8080 | uvicorn worker processes / port |

## Errors your app can get

| Status | Meaning |
|---|---|
| 401 | missing or wrong `x-dpdpgate-key` |
| 403 `policy_violation` | a rule stopped the request; the body names the rule and JSON path |
| 403 `permission_error` | Postgres mode: the organisation (tenant) is disabled |
| 413 | body over `DPDPGATE_MAX_BODY_BYTES`, or a message too long for name detection |
| 429 | app over its rate limit; with header `x-dpdpgate-quota: exceeded`, the organisation's monthly request limit (Postgres mode) |
| 502 / 504 | the model provider is unreachable / timed out |

Errors use the same JSON shape as OpenAI or Anthropic, so SDKs raise their usual exceptions.

## Audit log

One JSON line per request (to `DPDPGATE_AUDIT_LOG_PATH`, else stdout): app, model, decision, and
per finding the rule, JSON path, confidence, a masked value (`XXXXXXXXXXXXXXXXMNOP`) and a keyed
hash, so you can count repeats of the same value without storing it. Raw personal data is never
written. If a write fails, the error is logged and the request still completes; a fail-closed
option is planned.

## Known limits

With a config file the config is read at start (restart to change). [Postgres
mode](POSTGRES.md) reloads apps, keys and policies without a restart and shares audit and
usage across replicas. Rate limits are per worker process in both. An admin UI is next
([roadmap](ARCHITECTURE.md#8-v1-plan)). To test a policy without calling a model, use the
[inspect API](INSPECT.md).
