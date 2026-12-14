# Postgres mode

By default DPDP Gate reads its apps from a YAML file at start and writes audit events as JSON
lines. Postgres mode keeps apps, keys, policies and tenant state in Postgres instead, picks up
changes without a restart, and writes audit events and monthly usage to the same database.
Use it when something else manages apps (an admin tool, your own control plane, or the hosted
DPDP Gate Cloud), or when you run more than one replica.

The request path never waits on the database: apps are served from memory, and audit events
go through an in-process queue that a background thread writes in batches.

## Run it

```bash
# 1. a database the gateway can create tables in
export DPDPGATE_DATABASE_URL=postgresql://dpdpgate:<password>@db.internal:5432/dpdpgate
export DPDPGATE_AUDIT_HMAC_KEY=$(python -c "import secrets; print(secrets.token_urlsafe(48))")
export DPDPGATE_MASTER_KEY=$(dpdpgate new-master-key)   # only if apps use stored provider keys

# 2. create or update the gw_* tables (safe to run again, and from several replicas at once)
dpdpgate db migrate

# 3. start the gateway
dpdpgate serve --host 0.0.0.0
```

With pip, install the extra: `pip install 'dpdpgate[postgres]'` (psycopg 3). The Docker image
already includes it and runs `dpdpgate db migrate` before the server whenever
`DPDPGATE_DATABASE_URL` is set:

```bash
docker run -p 8080:8080 -e DPDPGATE_DATABASE_URL -e DPDPGATE_AUDIT_HMAC_KEY -e DPDPGATE_MASTER_KEY \
  ghcr.io/eulean-ai/dpdpgate
```

| Setting | Default | Meaning |
|---|---|---|
| `DPDPGATE_DATABASE_URL` | - | `postgresql://...`; turns on Postgres mode |
| `DPDPGATE_DB_POLL_SECONDS` | 2 | how often the gateway checks `gw_config_version` |

`DPDPGATE_DATABASE_URL` cannot be combined with `DPDPGATE_QUICKSTART` or
`DPDPGATE_CONFIG_YAML`; `DPDPGATE_CONFIG_PATH` is ignored. All other settings
([DEPLOY.md](DEPLOY.md#settings)) work as before. The gateway refuses to start if the database
is unreachable or not migrated. Once running, if the database goes away it keeps serving the
last loaded config and holds audit events in its queue until the database is back.

The database user needs to create tables and functions for `db migrate`, then select on the
config tables and insert/update on `gw_audit_events` and `gw_usage`.

## Schema

The gateway owns the `gw_*` tables. Source of truth:
[`0001_init.sql`](../gateway/src/dpdpgate/store/migrations/0001_init.sql). Applied migrations
are recorded in `gw_schema_migrations`; `db migrate` holds a `pg_advisory_lock` while it runs.

| Table | Written by | Holds |
|---|---|---|
| `gw_tenants` | control plane | `id`, `monthly_request_limit` (null = unlimited), `disabled` |
| `gw_apps` | control plane | `id`, `tenant_id`, `upstreams` (JSON), `policy` (JSON), `rate_limit_rpm`, `disabled` |
| `gw_app_keys` | control plane | `key_sha256` of each gateway key, `app_id`, `hint`, `revoked_at` |
| `gw_config_version` | triggers | one counter, bumped by any change to the three tables above |
| `gw_audit_events` | gateway | one row per request: decision, findings (HMAC + masked only), timings |
| `gw_usage` | gateway | requests per tenant per UTC month |

`upstreams` and `policy` use the same shapes as the YAML config ([DEPLOY.md](DEPLOY.md)):

```json
{"openai": {"base_url": "https://api.openai.com/v1"},
 "anthropic": {"base_url": "https://api.anthropic.com", "key_mode": "stored", "key_enc": "gAAAA..."}}
```

```json
{"packs": ["dpdp", "secrets"], "overrides": {"dpdp.pan": {"action": "block"}}}
```

`key_mode` may be `passthrough` or `stored` (encrypted with `DPDPGATE_MASTER_KEY`, see
`dpdpgate encrypt-key`). `env` is refused in Postgres mode: a row must not be able to name one
of the gateway's own environment variables and send it to an upstream. An app may have several
keys (rotate by adding one, then revoking the old one).

## How changes take effect

- Every `DPDPGATE_DB_POLL_SECONDS` the gateway reads `gw_config_version`. When it changed, it
  reads all tenants, enabled apps and non-revoked keys in one transaction, compiles each changed
  policy, and swaps the new set in at once. A new app, a revoked key or a policy edit is live
  within one poll interval, with no restart.
- A row that does not validate (unknown pack, bad URL, a stored key the master key cannot
  decrypt) is logged as `skipping app <id>: <reason>` and left out. Other apps keep working.
- A disabled app answers 401, like an unknown key. A disabled tenant answers 403
  `permission_error` "This organisation is disabled."
- `monthly_request_limit` is checked against `gw_usage` for the current UTC month (read each
  poll) plus this process's requests not yet written. Over the limit: 429 `rate_limit_error`,
  "Monthly request limit reached for this plan. Upgrade or contact us.", header
  `x-dpdpgate-quota: exceeded`. With several replicas each one sees the others' requests one
  poll later, so a tenant can go slightly over the limit.

## Audit and usage

Every request that passes authentication and the tenant checks is audited and counted:
proxied, blocked, rate limited and inspect calls alike. Requests rejected for a bad key, a
disabled tenant or the monthly limit are neither audited nor counted.

A background thread writes batches (every second or 200 events) into `gw_audit_events` and adds
them to `gw_usage` in the same transaction. The queue holds 10,000 events; when it is full (the
database has been down for a while) new events are dropped, counted, and an error is logged,
but requests are never slowed down. On shutdown the queue is flushed. Raw personal data is
never written: findings carry the rule, JSON path, confidence, a keyed HMAC and a masked value,
as in the JSONL audit.

## What the hosted product uses

DPDP Gate Cloud runs this open source gateway in Postgres mode. Its control plane (a separate,
private service) writes `gw_tenants`, `gw_apps` and `gw_app_keys` when customers sign up,
create apps, rotate keys or edit policies; it reads `gw_audit_events` and `gw_usage` for its
dashboard and billing, and calls [`POST /v1/dpdpgate/inspect`](INSPECT.md) for its "test this
app" button. The gateway never calls the control plane, and keeps serving if it is down. Nothing
in the gateway is specific to the hosted product: any control plane that writes these tables
works the same way.
