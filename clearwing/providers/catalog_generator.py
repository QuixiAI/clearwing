"""Single-authority Pydantic model catalog, overlay merger, and 3-axis runtime model router."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from clearwing.llm.pool import LLMProfile

_FORBIDDEN_PRIVATE_PREFIXES = ("auth/", "subscription/", "admin/", "runyour/")
_PLACEHOLDER_KEY_RE = re.compile(
    r"^(?:your[-_].*|sk-[x*]+|changeme|placeholder|example|dummy|test-key)$",
    re.IGNORECASE,
)


class TieredPricing(BaseModel):
    model_config = ConfigDict(extra="forbid")

    input_per_million: float = Field(ge=0.0)
    output_per_million: float = Field(ge=0.0)
    cache_read_per_million: float = Field(default=0.0, ge=0.0)
    cache_write_per_million: float = Field(default=0.0, ge=0.0)
    above_100k_input_per_million: float | None = Field(default=None, ge=0.0)
    above_200k_input_per_million: float | None = Field(default=None, ge=0.0)


class ModelCatalogRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    provider: str
    tier: Literal["small", "mid", "large"]
    context_window: int = Field(gt=0)
    max_output_tokens: int = Field(gt=0)
    supports_function_calling: bool = True
    supports_prompt_caching: bool = False
    supports_reasoning: bool = False
    disabled_params: tuple[str, ...] = ()
    pricing: TieredPricing

    @field_validator("id")
    @classmethod
    def _reject_private_prefixes(cls, value: str) -> str:
        low = value.strip().lower()
        for prefix in _FORBIDDEN_PRIVATE_PREFIXES:
            if low.startswith(prefix):
                raise ValueError(f"Public catalog forbids private model prefix {prefix!r}: {value!r}")
        return value.strip()


class ModelCatalog(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: int = 1
    models: list[ModelCatalogRecord]


def default_catalog_path() -> Path:
    return Path(__file__).parent / "data" / "catalog.json"


def load_model_catalog(path: Path | None = None) -> ModelCatalog:
    target = path or default_catalog_path()
    raw = json.loads(target.read_text(encoding="utf-8"))
    return ModelCatalog.model_validate(raw)


def catalog_sha256(path: Path | None = None) -> str:
    target = path or default_catalog_path()
    return hashlib.sha256(target.read_bytes()).hexdigest()


def is_valid_api_key(key: str | None) -> bool:
    if not key:
        return False
    cleaned = key.strip()
    if len(cleaned) < 12 or _PLACEHOLDER_KEY_RE.match(cleaned):
        return False
    return True


def select_model_chain(
    catalog: ModelCatalog,
    *,
    requested_tier: Literal["small", "mid", "large"],
    profile: Literal["eco", "max", "test"] = "eco",
    auth_priority: Sequence[str] = ("anthropic", "openai", "deepseek"),
    credentials: Mapping[str, str | None] | None = None,
) -> list[LLMProfile]:
    """3-axis runtime selection: Tier × AuthMethod priority × Profile (eco/max/test).

    Placeholder keys are silently dropped; returns an ordered fallback chain
    compatible with ``LLMPool``.
    """
    creds = credentials or {}
    effective_tier: Literal["small", "mid", "large"]
    if profile == "max":
        effective_tier = "large"
    elif profile == "test":
        effective_tier = "small"
    else:
        effective_tier = requested_tier

    by_provider: dict[str, list[ModelCatalogRecord]] = {}
    for rec in catalog.models:
        if rec.tier == effective_tier:
            by_provider.setdefault(rec.provider, []).append(rec)

    chain: list[LLMProfile] = []
    priority_score = len(auth_priority) * 10
    for provider in auth_priority:
        key = creds.get(provider)
        if not is_valid_api_key(key):
            continue
        for rec in by_provider.get(provider, ()):
            chain.append(
                LLMProfile(
                    profile_id=f"{provider}:{rec.id}",
                    model=rec.id,
                    provider=provider,
                    api_key=key,
                    priority=priority_score,
                    context_window=rec.context_window,
                    enabled=True,
                )
            )
            priority_score -= 1
    return chain


def apply_overlay(catalog: ModelCatalog, overlay: dict[str, Any]) -> ModelCatalog:
    """Apply an overlay (exclusions + extra records) deterministically."""
    excluded = set(overlay.get("exclude_ids", []))
    merged = [m for m in catalog.models if m.id not in excluded]
    for extra in overlay.get("extra_models", []):
        merged.append(ModelCatalogRecord.model_validate(extra))
    return ModelCatalog(schema_version=catalog.schema_version, models=merged)
