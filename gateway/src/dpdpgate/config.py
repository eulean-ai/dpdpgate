"""Settings (env) and app registry (file or inline YAML here; Postgres in dpdpgate.store).

Secrets never live in the config file in plaintext:
  - gateway API keys are stored as sha256 (keys are 256-bit random, so a plain hash is safe)
  - stored upstream provider keys are Fernet-encrypted with DPDPGATE_MASTER_KEY
"""

from __future__ import annotations

import hashlib
import logging
import os
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Literal

import yaml
from cryptography.fernet import Fernet
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .catalog import Catalog, NerOptions, load_catalog
from .inspect import Inspector
from .policy import CompiledPolicy, Policy, compile_policy

GATEWAY_KEY_PREFIX = "dpg_"
ProviderKind = Literal["openai", "anthropic"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="DPDPGATE_", extra="ignore")

    config_path: Path = Path("config/gateway.yaml")
    # Inline registry YAML, wins over config_path. For PaaS (Railway) where files are awkward.
    # Holds only key hashes and env-var names, never secrets.
    config_yaml: str | None = None
    # Extension folders (or folders of extension folders). Env: JSON list.
    extension_dirs: list[Path] = Field(default_factory=list)
    # Person-name detection (pack 'names'): local model folder from `dpdpgate models fetch`.
    ner_model_dir: Path | None = None
    ner_threads: int = Field(default=2, ge=1, le=64)  # onnxruntime threads per inference
    ner_max_chars: int = Field(default=20_000, ge=1)  # longer texts are refused, not skipped
    master_key: SecretStr | None = None  # Fernet key; required only if any app stores a key
    # Keys the value hashes in audit records. Required, except in quickstart (then generated).
    audit_hmac_key: SecretStr | None = None
    # Quickstart: no config file. One app with every loaded pack (built-ins, names, extensions),
    # OpenAI and Anthropic upstreams with the client's own provider key (passthrough).
    quickstart: bool = False
    quickstart_key: SecretStr | None = None  # gateway key to use; generated and logged if unset
    quickstart_openai_base_url: str = "https://api.openai.com/v1"
    quickstart_anthropic_base_url: str = "https://api.anthropic.com"
    audit_log_path: Path | None = None  # JSONL audit sink; stdout if unset
    max_body_bytes: int = 2_000_000
    rate_limit_rpm: int = 600  # per app, default if app sets none
    upstream_connect_timeout_s: float = 10.0
    upstream_read_timeout_s: float = 600.0
    # Postgres mode: registry, audit and usage in the database (docs/POSTGRES.md). Needs the
    # postgres extra. Replaces the config file; cannot be combined with quickstart/config_yaml.
    database_url: SecretStr | None = None
    db_poll_seconds: float = Field(default=2.0, gt=0, le=3600)  # config_version poll interval

    @field_validator("audit_hmac_key")
    @classmethod
    def _long_enough(cls, v: SecretStr | None) -> SecretStr | None:
        if v is not None and len(v.get_secret_value()) < 32:
            raise ValueError("audit_hmac_key must be at least 32 chars")
        return v

    @field_validator("database_url")
    @classmethod
    def _pg_url(cls, v: SecretStr | None) -> SecretStr | None:
        if v is not None and not v.get_secret_value().startswith(("postgresql://", "postgres://")):
            raise ValueError("database_url must start with postgresql:// or postgres://")
        return v

    @field_validator("quickstart_key")
    @classmethod
    def _gateway_key(cls, v: SecretStr | None) -> SecretStr | None:
        if v is not None:
            k = v.get_secret_value()
            if not k.startswith(GATEWAY_KEY_PREFIX) or len(k) < 36:
                raise ValueError("quickstart_key must start with dpg_ and be at least 36 chars")
        return v

    @model_validator(mode="after")
    def _modes(self) -> Settings:
        if self.quickstart and self.config_yaml:
            raise ValueError("quickstart and config_yaml are both set; use one")
        if self.database_url is not None and (self.quickstart or self.config_yaml):
            raise ValueError(
                "database_url cannot be combined with quickstart or config_yaml; use one"
            )
        if not self.quickstart and self.audit_hmac_key is None:
            raise ValueError("DPDPGATE_AUDIT_HMAC_KEY is required (or set DPDPGATE_QUICKSTART=1)")
        return self


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class UpstreamConfig(_Strict):
    # OpenAI-compatible: base URL including /v1 (as SDKs take it). Anthropic: without /v1.
    base_url: str
    # passthrough: client sends its provider key; stored: Fernet-encrypted in key_enc;
    # env: read from the env var named in key_env (PaaS secret store, e.g. Railway variables)
    key_mode: Literal["passthrough", "stored", "env"] = "passthrough"
    key_enc: str | None = None
    key_env: str | None = Field(default=None, pattern=r"^[A-Z][A-Z0-9_]*$")

    @model_validator(mode="after")
    def _mode_fields(self) -> UpstreamConfig:
        if self.key_mode == "stored" and not self.key_enc:
            raise ValueError("key_mode stored needs key_enc")
        if self.key_mode == "env" and not self.key_env:
            raise ValueError("key_mode env needs key_env")
        return self

    @field_validator("base_url")
    @classmethod
    def _url(cls, v: str) -> str:
        if not v.startswith(("https://", "http://")):
            raise ValueError("base_url must be http(s)")
        return v.rstrip("/")


class AppConfig(_Strict):
    id: str
    tenant: str
    key_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    upstreams: dict[ProviderKind, UpstreamConfig]
    policy: Policy
    rate_limit_rpm: int | None = None


class GatewayConfig(_Strict):
    apps: list[AppConfig]


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def new_gateway_key() -> str:
    return GATEWAY_KEY_PREFIX + secrets.token_urlsafe(32)


@dataclass(frozen=True, slots=True)
class AppRuntime:
    cfg: AppConfig
    compiled: CompiledPolicy
    inspector: Inspector


class Admission(StrEnum):
    """Whether an authenticated app may make a request now (tenant state, Postgres mode)."""

    OK = "ok"
    TENANT_DISABLED = "tenant_disabled"
    QUOTA_EXCEEDED = "quota_exceeded"


class Registry:
    def __init__(
        self,
        cfg: GatewayConfig,
        catalog: Catalog,
        master_key: SecretStr | None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.catalog = catalog
        env = os.environ if env is None else env
        self._env_keys: dict[str, str] = {}
        self._fernet = Fernet(master_key.get_secret_value().encode()) if master_key else None
        self._by_hash: dict[str, AppRuntime] = {}
        for app in cfg.apps:
            if app.key_sha256 in self._by_hash:
                raise ValueError(f"duplicate gateway key for app {app.id}")
            self._by_hash[app.key_sha256] = self.build_runtime(app, env)

    def build_runtime(
        self, app: AppConfig, env: Mapping[str, str] | None, allow_env: bool = True
    ) -> AppRuntime:
        """Checks the app's upstream keys and compiles its policy. Raises ValueError (or
        cryptography.fernet.InvalidToken) on a bad app; messages never contain key material."""
        for kind, up in app.upstreams.items():
            if up.key_mode == "stored":
                if not up.key_enc or self._fernet is None:
                    raise ValueError(f"app {app.id}/{kind}: stored key needs key_enc + master_key")
                self._fernet.decrypt(up.key_enc.encode())  # fail fast on bad token
            elif up.key_mode == "env":
                if not allow_env or env is None:
                    raise ValueError(f"app {app.id}/{kind}: key_mode env is not allowed here")
                assert up.key_env is not None
                val = env.get(up.key_env, "").strip()
                if not val:  # fail fast: a missing key must not surface as upstream 401s
                    raise ValueError(f"app {app.id}/{kind}: env var {up.key_env} is not set")
                self._env_keys[up.key_env] = val
        compiled = compile_policy(app.policy, self.catalog)
        return AppRuntime(app, compiled, Inspector(compiled))

    def lookup(self, gateway_key: str) -> AppRuntime | None:
        return self._by_hash.get(hash_key(gateway_key))

    def admit(self, rt: AppRuntime) -> Admission:
        """File-backed apps have no tenant state: always OK. Postgres mode overrides this."""
        return Admission.OK

    async def reload_soon(self, timeout_s: float) -> bool:
        """Ask for an immediate reload of the app list and wait for it (Postgres mode).

        Returns True if a reload finished in time. File-backed registries never change: False.
        """
        return False

    def close(self) -> None:
        """Stop background work (Postgres mode). Nothing to do for a file-backed registry."""

    def upstream_key(self, up: UpstreamConfig) -> str:
        if up.key_mode == "env":
            assert up.key_env is not None
            return self._env_keys[up.key_env]
        assert self._fernet is not None and up.key_enc is not None
        return self._fernet.decrypt(up.key_enc.encode()).decode()

    @classmethod
    def from_settings(cls, s: Settings) -> Registry:
        catalog = settings_catalog(s)
        if s.database_url is not None:
            raise ValueError("Postgres mode: use dpdpgate.store.open_postgres(settings)")
        if s.quickstart:
            return cls(quickstart_config(s, catalog), catalog, s.master_key)
        raw = yaml.safe_load(s.config_yaml or s.config_path.read_text(encoding="utf-8"))
        return cls(GatewayConfig.model_validate(raw), catalog, s.master_key)


def settings_catalog(s: Settings) -> Catalog:
    """Packs and detectors: built-ins, extensions, and names if a model folder is set."""
    ner = NerOptions(s.ner_model_dir, s.ner_threads, s.ner_max_chars) if s.ner_model_dir else None
    return load_catalog(s.extension_dirs, ner)


def quickstart_config(s: Settings, catalog: Catalog) -> GatewayConfig:
    """Single-app config for trying DPDP Gate with no files. Logs the gateway key if generated."""
    if s.quickstart_key is not None:
        key, shown = s.quickstart_key.get_secret_value(), "(from DPDPGATE_QUICKSTART_KEY)"
    else:
        key = new_gateway_key()
        shown = key
    packs = sorted(catalog.packs)  # every loaded pack: built-ins, names if present, extensions
    cfg = GatewayConfig(
        apps=[
            AppConfig(
                id="quickstart",
                tenant="local",
                key_sha256=hash_key(key),
                upstreams={
                    "openai": UpstreamConfig(base_url=s.quickstart_openai_base_url),
                    "anthropic": UpstreamConfig(base_url=s.quickstart_anthropic_base_url),
                },
                policy=Policy(packs=packs),
            )
        ]
    )
    logging.getLogger("dpdpgate").warning(
        "QUICKSTART mode: packs %s; your app keeps its own OpenAI/Anthropic key.\n"
        "  gateway key: %s\n  send it as header x-dpdpgate-key. Not for production: "
        "use a config file (docs/DEPLOY.md).",
        ", ".join(packs),
        shown,
    )
    return cfg
