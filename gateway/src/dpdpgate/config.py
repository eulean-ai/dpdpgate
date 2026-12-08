"""Settings (env) and app registry (file-backed in M1; Postgres-backed in M2).

Secrets never live in the config file in plaintext:
  - gateway API keys are stored as sha256 (keys are 256-bit random, so a plain hash is safe)
  - stored upstream provider keys are Fernet-encrypted with DPDPGATE_MASTER_KEY
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import yaml
from cryptography.fernet import Fernet
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .inspect import Inspector
from .policy import CompiledPolicy, Policy, RulePack, compile_policy, load_builtin_packs

GATEWAY_KEY_PREFIX = "dpg_"
ProviderKind = Literal["openai", "anthropic"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="DPDPGATE_", extra="ignore")

    config_path: Path = Path("config/gateway.yaml")
    extra_pack_dirs: list[Path] = Field(default_factory=list)
    master_key: SecretStr | None = None  # Fernet key; required only if any app stores a key
    audit_hmac_key: SecretStr  # keys the value hashes in audit records; required
    audit_log_path: Path | None = None  # JSONL audit sink; stdout if unset
    max_body_bytes: int = 2_000_000
    rate_limit_rpm: int = 600  # per app, default if app sets none
    upstream_connect_timeout_s: float = 10.0
    upstream_read_timeout_s: float = 600.0

    @field_validator("audit_hmac_key")
    @classmethod
    def _long_enough(cls, v: SecretStr) -> SecretStr:
        if len(v.get_secret_value()) < 32:
            raise ValueError("audit_hmac_key must be at least 32 chars")
        return v


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class UpstreamConfig(_Strict):
    # OpenAI-compatible: base URL including /v1 (as SDKs take it). Anthropic: without /v1.
    base_url: str
    key_mode: Literal["passthrough", "stored"] = "passthrough"
    key_enc: str | None = None  # Fernet token when key_mode == stored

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


class Registry:
    def __init__(
        self, cfg: GatewayConfig, packs: dict[str, RulePack], master_key: SecretStr | None
    ) -> None:
        self.packs = packs
        self._fernet = Fernet(master_key.get_secret_value().encode()) if master_key else None
        self._by_hash: dict[str, AppRuntime] = {}
        for app in cfg.apps:
            if app.key_sha256 in self._by_hash:
                raise ValueError(f"duplicate gateway key for app {app.id}")
            for kind, up in app.upstreams.items():
                if up.key_mode == "stored":
                    if not up.key_enc or self._fernet is None:
                        raise ValueError(
                            f"app {app.id}/{kind}: stored key needs key_enc + master_key"
                        )
                    self._fernet.decrypt(up.key_enc.encode())  # fail fast on bad token
            compiled = compile_policy(app.policy, packs)
            self._by_hash[app.key_sha256] = AppRuntime(app, compiled, Inspector(compiled))

    def lookup(self, gateway_key: str) -> AppRuntime | None:
        return self._by_hash.get(hash_key(gateway_key))

    def upstream_key(self, up: UpstreamConfig) -> str:
        assert self._fernet is not None and up.key_enc is not None
        return self._fernet.decrypt(up.key_enc.encode()).decode()

    @classmethod
    def from_settings(cls, s: Settings) -> Registry:
        raw = yaml.safe_load(s.config_path.read_text(encoding="utf-8"))
        return cls(
            GatewayConfig.model_validate(raw), load_builtin_packs(s.extra_pack_dirs), s.master_key
        )
