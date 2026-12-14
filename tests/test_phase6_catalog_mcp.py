"""Tests for Phase 6 model catalog, 3-axis routing, Engagement Control-Plane MCP, and plugin slots."""

from __future__ import annotations

import base64
import json
import time

import pytest
from pydantic import ValidationError

from clearwing.core.contracts import (
    HostIntegration,
    MiddlewareContribution,
    NullHostIntegration,
    SafetyDeclaration,
    SafetyRegistry,
    ToolContribution,
)
from clearwing.core.slots import MiddlewareSlot, SafetyOverrideViolation
from clearwing.mcp.auth import (
    MCPAuthError,
    validate_asymmetric_jwt_structure,
    validate_bind_host,
    verify_shared_secret,
)
from clearwing.mcp.control_plane import EngagementControlPlane
from clearwing.providers.catalog_generator import (
    ModelCatalogRecord,
    apply_overlay,
    catalog_sha256,
    load_model_catalog,
    select_model_chain,
)


def _fake_jwt(header: dict, claims: dict) -> str:
    h = base64.urlsafe_b64encode(json.dumps(header).encode()).decode().rstrip("=")
    c = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"{h}.{c}.sig"


def test_model_catalog_validation_overlay_and_3axis_routing():
    cat = load_model_catalog()
    assert len(cat.models) >= 6
    assert len(catalog_sha256()) == 64

    # Private prefixes forbidden in public catalog
    with pytest.raises(ValidationError):
        ModelCatalogRecord(
            id="auth/private-model",
            provider="anthropic",
            tier="mid",
            context_window=100000,
            max_output_tokens=8192,
            pricing={"input_per_million": 1.0, "output_per_million": 2.0},  # type: ignore[arg-type]
        )

    # 3-axis routing drops placeholder keys & orders by auth priority
    chain = select_model_chain(
        cat,
        requested_tier="mid",
        profile="max",  # upgrades to large
        auth_priority=("anthropic", "openai"),
        credentials={"anthropic": "your-api-key-here", "openai": "sk-real-key-1234567890"},
    )
    assert len(chain) == 1
    assert chain[0].model == "gpt-5"

    overlaid = apply_overlay(cat, {"exclude_ids": ["gpt-5-mini"]})
    assert all(m.id != "gpt-5-mini" for m in overlaid.models)


def test_mcp_auth_guards_and_engagement_control_plane(tmp_path):
    validate_bind_host("127.0.0.1", auth_mode="none")
    with pytest.raises(MCPAuthError):
        validate_bind_host("0.0.0.0", auth_mode="none")
    assert verify_shared_secret("tok-123", "tok-123") is True
    assert verify_shared_secret("tok-123", "other") is False

    # HS256 explicitly banned; RS256 accepted
    hs_tok = _fake_jwt({"alg": "HS256"}, {"exp": time.time() + 300})
    with pytest.raises(MCPAuthError):
        validate_asymmetric_jwt_structure(hs_tok)

    rs_tok = _fake_jwt(
        {"alg": "RS256"},
        {"exp": time.time() + 300, "iss": "https://auth.example", "aud": "clearwing", "scope": "eng:run"},
    )
    parsed = validate_asymmetric_jwt_structure(
        rs_tok,
        expected_issuer="https://auth.example",
        expected_audience="clearwing",
        required_scopes=("eng:run",),
    )
    assert parsed.alg == "RS256"

    cp = EngagementControlPlane(pinned_engagement_id="eng-pinned")
    started = cp.start_engagement(
        workspace=tmp_path,
        in_scope=["*.example.com"],
        goals=["Audit web app"],
    )
    assert started["engagement_id"] == "eng-pinned"
    cp.send_message("eng-pinned", "Focus on /api")
    page = cp.transcript("eng-pinned", after_index=-1)
    assert len(page["messages"]) == 1
    findings = cp.engagement_findings("eng-pinned", include_sarif=True)
    assert findings["sarif"]["version"] == "2.1.0"
    assert cp.cancel_engagement("eng-pinned")["status"] == "cancelled"

    # Workspace pinning forbids cross-engagement access
    with pytest.raises(PermissionError):
        cp.engagement_status("other-eng")


def test_plugin_contracts_and_additive_safety_registry(monkeypatch):
    monkeypatch.delenv("CLEARWING_ALLOW_SAFETY_OVERRIDES", raising=False)
    with pytest.raises(ValueError):
        ToolContribution(name="my_tool", roles=())

    reg = SafetyRegistry()
    reg.register(SafetyDeclaration(protected_slots=frozenset({MiddlewareSlot.SKILLS})))

    # Attempting to replace safety-critical or plugin-protected slot raises SafetyOverrideViolation
    with pytest.raises(SafetyOverrideViolation):
        reg.check_middleware(
            MiddlewareContribution(slot=MiddlewareSlot.INTERCEPT, roles=("recon",), replace=True)
        )
    with pytest.raises(SafetyOverrideViolation):
        reg.check_middleware(
            MiddlewareContribution(slot=MiddlewareSlot.SKILLS, roles=("recon",), replace=True)
        )

    assert isinstance(NullHostIntegration(), HostIntegration)
