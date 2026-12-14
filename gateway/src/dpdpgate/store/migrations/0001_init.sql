create table gw_config_version (
  id integer primary key default 1 check (id = 1),
  version bigint not null default 0
);
insert into gw_config_version (id, version) values (1, 0);

create table gw_tenants (
  id text primary key check (length(id) between 1 and 64),
  monthly_request_limit bigint check (monthly_request_limit >= 0), -- null = unlimited
  disabled boolean not null default false,
  updated_at timestamptz not null default now()
);

create table gw_apps (
  id text primary key check (length(id) between 1 and 64),
  tenant_id text not null references gw_tenants(id) on delete cascade,
  upstreams jsonb not null,   -- {"openai": UpstreamConfig, "anthropic": UpstreamConfig}
  policy jsonb not null,      -- dpdpgate.policy.Policy as JSON
  rate_limit_rpm integer,     -- null = gateway default, 0 = unlimited
  disabled boolean not null default false,
  updated_at timestamptz not null default now()
);
create index gw_apps_tenant on gw_apps (tenant_id);

create table gw_app_keys (
  key_sha256 text primary key check (key_sha256 ~ '^[0-9a-f]{64}$'),
  app_id text not null references gw_apps(id) on delete cascade,
  hint text not null,         -- first 12 characters of the key ("dpg_" + 8), display only
  created_at timestamptz not null default now(),
  revoked_at timestamptz
);
create index gw_app_keys_app on gw_app_keys (app_id);

create function gw_bump_config_version() returns trigger language plpgsql as $$
begin
  update gw_config_version set version = version + 1 where id = 1;
  return null;
end $$;
create trigger gw_tenants_bump after insert or update or delete on gw_tenants
  for each statement execute function gw_bump_config_version();
create trigger gw_apps_bump after insert or update or delete on gw_apps
  for each statement execute function gw_bump_config_version();
create trigger gw_app_keys_bump after insert or update or delete on gw_app_keys
  for each statement execute function gw_bump_config_version();

create table gw_audit_events (
  id bigserial primary key,
  ts timestamptz not null,
  request_id text not null,
  tenant_id text not null,    -- no foreign keys: audit outlives deleted apps
  app_id text not null,
  protocol text not null,     -- openai | anthropic | inspect
  model text,
  stream boolean not null,
  decision text not null,     -- allow | flag | tokenise | redact | block (strictest applied)
  finding_count integer not null,
  findings jsonb not null,            -- list of FindingRecord (audit.py)
  response_findings jsonb not null,   -- list of FindingRecord
  upstream_status integer,
  gateway_ms real not null,
  total_ms real not null,
  error text
);
create index gw_audit_tenant_ts on gw_audit_events (tenant_id, ts desc);

create table gw_usage (
  tenant_id text not null,
  month date not null,        -- first day of the month, UTC
  requests bigint not null default 0,
  primary key (tenant_id, month)
);
