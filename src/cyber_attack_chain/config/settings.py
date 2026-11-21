"""
Runtime configuration, read from environment variables and an optional ``.env`` file.

Every variable is documented in ``.env.example``.  Values are validated when they are first
used, and a bad configuration produces one readable ``ConfigurationError`` that names the
settings at fault instead of a stack trace from the middle of a pipeline run.  Rules that involve
several settings (credentials must be an API key or a user with a password; a CA bundle needs an
https host) are checked only once every setting is valid on its own, so correcting the listed
ones can bring another to light.

``settings`` is a lazy proxy: importing this module never reads the environment, so
``attack-chain --help`` and the unit tests work without credentials.  The first attribute
access builds (and caches) the real ``Settings`` object.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal, Optional
from urllib.parse import urlsplit, urlunsplit

from pydantic import Field, SecretStr, ValidationError, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from cyber_attack_chain.config.constants import DEFAULT_SEPSES_BASE_URI
from cyber_attack_chain.utils.uris import normalize_base_uri

__all__ = [
    "ConfigurationError",
    "Settings",
    "get_settings",
    "is_valid_es_time",
    "reset_settings",
    "settings",
]

NEO4J_SCHEMES = ("bolt://", "bolt+s://", "bolt+ssc://", "neo4j://", "neo4j+s://", "neo4j+ssc://")
_LOG_LEVELS = {
    "CRITICAL": "CRITICAL",
    "FATAL": "CRITICAL",
    "ERROR": "ERROR",
    "WARNING": "WARNING",
    "WARN": "WARNING",
    "INFO": "INFO",
    "DEBUG": "DEBUG",
}

# --------------------------------------------------------------- Elasticsearch date math
_MATH = r"(?:[+-]\d+[yMwdhHms]|/[yMwdhHms])*"
_DATE = r"\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?)?(?:Z|[+-]\d{2}(?::?\d{2})?)?"
_NOW_RE = re.compile(rf"^now{_MATH}$")
_DATE_RE = re.compile(rf"^{_DATE}$")
_ANCHORED_RE = re.compile(rf"^{_DATE}\|\|{_MATH}$")
_EPOCH_MILLIS_RE = re.compile(r"^\d{13}$")
_INDEX_PREFIX_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,200}$")
_KEEP_ALIVE_RE = re.compile(r"^[1-9]\d*(?:ms|s|m|h|d)$")


def is_valid_es_time(value: str) -> bool:
    """
    Format check for a bound of an Elasticsearch ``range`` query on a date field:
    date math (``now-1d/d``), an ISO date or date-time, an anchored expression
    (``2026-01-01||+1M/d``) or epoch milliseconds.  Calendar validity is left to the server.
    """
    text = str(value).strip()
    return bool(
        _NOW_RE.match(text)
        or _DATE_RE.match(text)
        or _ANCHORED_RE.match(text)
        or _EPOCH_MILLIS_RE.match(text)
    )


class ConfigurationError(RuntimeError):
    """The environment does not describe a usable configuration."""


class Settings(BaseSettings):
    """All tunables of the pipeline.  Field names are the environment variable names."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        env_ignore_empty=True,
        extra="ignore",
        # a rejected value (a URL with a password in it, say) must not end up in an error message
        hide_input_in_errors=True,
    )

    # ========== Elasticsearch: connection ==========
    ELASTIC_HOST: str = Field(..., min_length=1)
    # Path under which Elasticsearch is exposed by a reverse proxy; empty for none.
    ELASTIC_PATH_PREFIX: str = "/elastic"
    #ELASTIC_PATH_PREFIX: str = ""
    ELASTIC_USER: Optional[str] = None
    ELASTIC_PASSWORD: Optional[SecretStr] = None
    ELASTIC_API_KEY: Optional[SecretStr] = None
    ELASTIC_VERIFY_CERTS: bool = True
    ELASTIC_CA_CERTS: Optional[Path] = None
    ELASTIC_REQUEST_TIMEOUT: int = Field(30, ge=1, le=600)
    ELASTIC_MAX_RETRIES: int = Field(3, ge=0, le=10)

    # ========== Elasticsearch: reading alerts ==========
    ELASTIC_INDEX_PATTERN: str = Field(".internal.alerts-security.alerts-default-*", min_length=1)
    ELASTIC_PAGE_SIZE: int = Field(10000, ge=1, le=10_000)
    ELASTIC_PIT_KEEP_ALIVE: str = "2m"
    CHAIN_MAX_ALERTS_SCANNED: int = Field(50_000, ge=1)

    # ========== Elasticsearch: storing standardized chains ==========
    TARGET_INDEX_PREFIX: str = "attack-chains"
    # "daily": <prefix>-YYYYMMDD after the UTC day a chain started (see ElasticSearchClient.index_for),
    # so a re-run replaces the document it already stored.  "none": a single <prefix> index.
    TARGET_INDEX_ROLLOVER: Literal["daily", "none"] = "daily"

    # ========== Neo4j ==========
    NEO4J_URI: str = "bolt://localhost:7687"
    NEO4J_USER: str = "neo4j"
    NEO4J_PASSWORD: SecretStr = Field(..., min_length=1)
    NEO4J_DATABASE: Optional[str] = None
    NEO4J_MAX_POOL_SIZE: int = Field(100, ge=1)
    NEO4J_ACQUIRE_TIMEOUT: int = Field(60, ge=1)
    NEO4J_WRITE_RETRIES: int = Field(5, ge=0, le=20)

    # ========== Query parameters ==========
    TIME_RANGE_GTE: str = "now-1y"
    TIME_RANGE_LTE: str = "now"
    MIN_RISK_SCORE: int = Field(0, ge=0, le=100)
    MAX_CHAINS: int = Field(100, ge=1, le=500)
    MAX_CHAIN_SIZE: int = Field(100, ge=1, le=1000)

    # ========== Chain correlation (see correlation/chain_correlator.py) ==========
    CHAIN_HOST_GAP_MINUTES: float = Field(30, gt=0)
    CHAIN_LINEAGE_WINDOW_HOURS: float = Field(24, gt=0)
    CHAIN_LATERAL_WINDOW_MINUTES: float = Field(30, gt=0)
    CHAIN_MAX_SPAN_HOURS: float = Field(72, gt=0)
    CHAIN_MIN_SIZE: int = Field(2, ge=1)
    CHAIN_MIN_TACTICS: int = Field(0, ge=0)
    CHAIN_MAX_LATERAL_FAN: int = Field(5, ge=1)
    CHAIN_ENABLE_HOST_SESSIONS: bool = True
    CHAIN_ENABLE_LATERAL: bool = True

    # ========== Logging ==========
    LOG_LEVEL: str = "INFO"
    LOG_FILE: Optional[Path] = None

    # ========== SEPSes ontology ==========
    SEPSES_BASE_URI: str = DEFAULT_SEPSES_BASE_URI

    # ========== Optional integrations ==========
    NEODASH_URL: Optional[str] = None

    # ------------------------------------------------------------------- validators
    @field_validator(
        "ELASTIC_USER",
        "ELASTIC_PASSWORD",
        "ELASTIC_API_KEY",
        "ELASTIC_CA_CERTS",
        "NEO4J_DATABASE",
        "LOG_FILE",
        "NEODASH_URL",
        mode="before",
    )
    @classmethod
    def _blank_is_unset(cls, value: Any) -> Any:
        return None if isinstance(value, str) and not value.strip() else value

    @field_validator("ELASTIC_HOST")
    @classmethod
    def _check_elastic_host(cls, value: str) -> str:
        text = value.strip().rstrip("/")
        parts = urlsplit(text)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("must be a full http(s) URL such as https://host:9200 (value not shown)")
        if parts.username or parts.password:
            # a password inside the URL would end up in logs and error messages
            raise ValueError("must not contain credentials; use ELASTIC_USER/ELASTIC_PASSWORD or ELASTIC_API_KEY")
        parts.port  # noqa: B018 - raises ValueError for a malformed port such as ":abc"
        return text

    @field_validator("ELASTIC_PATH_PREFIX")
    @classmethod
    def _normalise_path_prefix(cls, value: str) -> str:
        # An empty variable is ignored by pydantic-settings (the default applies), so "/" is how
        # a deployment without a reverse-proxy prefix says "none".
        text = value.strip().strip("/")
        return f"/{text}" if text else ""

    @field_validator("ELASTIC_CA_CERTS")
    @classmethod
    def _check_ca_file(cls, value: Optional[Path]) -> Optional[Path]:
        if value is not None and not value.is_file():
            raise ValueError(f"CA bundle not found: {value}")
        return value

    @field_validator("ELASTIC_PIT_KEEP_ALIVE")
    @classmethod
    def _check_keep_alive(cls, value: str) -> str:
        text = value.strip()
        if not _KEEP_ALIVE_RE.match(text):
            raise ValueError(f"must look like 30s, 2m or 1h, got {value!r}")
        return text

    @field_validator("TARGET_INDEX_PREFIX")
    @classmethod
    def _check_index_prefix(cls, value: str) -> str:
        text = value.strip()
        if not _INDEX_PREFIX_RE.match(text):
            raise ValueError(
                "must be a lower-case Elasticsearch index name (letters, digits, '.', '_', '-'; "
                f"not starting with a separator), got {value!r}"
            )
        return text

    @field_validator("TARGET_INDEX_ROLLOVER", mode="before")
    @classmethod
    def _lower_rollover(cls, value: Any) -> Any:
        return value.strip().lower() if isinstance(value, str) else value

    @field_validator("NEO4J_URI")
    @classmethod
    def _check_neo4j_uri(cls, value: str) -> str:
        text = value.strip()
        # the value is never echoed: a user who put "user:password@host" here must not see it in an error message
        if not text.startswith(NEO4J_SCHEMES) or not urlsplit(text).hostname:
            raise ValueError(f"must start with one of {', '.join(NEO4J_SCHEMES)} and name a host (value not shown)")
        parts = urlsplit(text)
        if parts.username or parts.password:
            raise ValueError("must not contain credentials; use NEO4J_USER and NEO4J_PASSWORD")
        return text

    @field_validator("TIME_RANGE_GTE", "TIME_RANGE_LTE")
    @classmethod
    def _check_time_bound(cls, value: str) -> str:
        text = value.strip()
        if not is_valid_es_time(text):
            raise ValueError(
                f"not an Elasticsearch date expression (try now-24h, now/d or 2026-01-31T00:00:00Z), got {value!r}"
            )
        return text

    @field_validator("LOG_LEVEL")
    @classmethod
    def _check_log_level(cls, value: str) -> str:
        level = _LOG_LEVELS.get(value.strip().upper())
        if level is None:
            raise ValueError(f"must be one of {', '.join(sorted(set(_LOG_LEVELS.values())))}, got {value!r}")
        return level

    @field_validator("SEPSES_BASE_URI")
    @classmethod
    def _check_sepses_uri(cls, value: str) -> str:
        return normalize_base_uri(value)

    @field_validator("NEODASH_URL")
    @classmethod
    def _check_neodash_url(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return value
        text = value.strip()
        parts = urlsplit(text)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("must be an http(s) URL such as http://localhost:5005 (value not shown)")
        if parts.username or parts.password:  # the URL is printed by `show-attack-chain` and `config`
            raise ValueError("must not contain credentials")
        return text

    @model_validator(mode="after")
    def _require_elastic_credentials(self) -> "Settings":
        if self.ELASTIC_API_KEY is None and not (self.ELASTIC_USER and self.ELASTIC_PASSWORD):
            raise ValueError("Elasticsearch credentials missing: set ELASTIC_API_KEY, or both ELASTIC_USER and ELASTIC_PASSWORD")
        return self

    @model_validator(mode="after")
    def _ca_bundle_needs_https(self) -> "Settings":
        # elastic-transport refuses TLS options (a CA file) for an http:// host, on first use
        if self.ELASTIC_CA_CERTS is not None and urlsplit(self.ELASTIC_HOST).scheme != "https":
            raise ValueError("ELASTIC_CA_CERTS only makes sense with an https:// ELASTIC_HOST")
        return self

    # -------------------------------------------------------------------- helpers
    @property
    def elastic_url(self) -> str:
        """``ELASTIC_HOST`` with the reverse-proxy path prefix applied."""
        parts = urlsplit(self.ELASTIC_HOST)
        path = self.ELASTIC_PATH_PREFIX or parts.path.rstrip("/")
        return urlunsplit((parts.scheme, parts.netloc, path, "", ""))

    def get_target_index(self, when: Optional[datetime] = None) -> str:
        """
        Name of the index standardized chains are written to.

        With daily rollover the date is the UTC date of ``when`` (now by default); a naive
        ``when`` is taken to be UTC, like every timestamp Elasticsearch stores.
        """
        if self.TARGET_INDEX_ROLLOVER == "none":
            return self.TARGET_INDEX_PREFIX
        moment = when or datetime.now(timezone.utc)
        moment = moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment.astimezone(timezone.utc)
        return f"{self.TARGET_INDEX_PREFIX}-{moment:%Y%m%d}"

    def target_index_patterns(self) -> list:
        """Index patterns the standardized-chain template applies to."""
        return [self.TARGET_INDEX_PREFIX, f"{self.TARGET_INDEX_PREFIX}-*"]


# ------------------------------------------------------------------ lazy singleton
def _describe(error: ValidationError) -> str:
    lines = ["Invalid or missing configuration:"]
    for item in error.errors():
        where = ".".join(str(part) for part in item.get("loc", ())) or "settings"
        message = str(item.get("msg", "invalid value"))
        if message.startswith("Value error, "):
            message = message[len("Value error, "):]
        lines.append(f"  - {where}: {message}")
    lines.append("Set these in the environment or in a .env file (see .env.example).")
    return "\n".join(lines)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Build the settings once; raise ``ConfigurationError`` listing every problem."""
    try:
        return Settings()
    except ValidationError as exc:
        raise ConfigurationError(_describe(exc)) from None


def reset_settings() -> None:
    """Forget the cached settings so the next access re-reads the environment (tests)."""
    get_settings.cache_clear()


class _SettingsProxy:
    """Stands in for a ``Settings`` instance and builds it on first use."""

    __slots__ = ()

    def __getattr__(self, name: str) -> Any:
        return getattr(get_settings(), name)

    def __setattr__(self, name: str, value: Any) -> None:
        setattr(get_settings(), name, value)

    def __delattr__(self, name: str) -> None:
        delattr(get_settings(), name)

    def __dir__(self) -> list:
        return dir(get_settings())

    def __repr__(self) -> str:
        return "<lazy cyber_attack_chain settings>"


settings: Settings = _SettingsProxy()  # type: ignore[assignment]
