"""Unit tests for Wave 2B: PinnedDialer, TargetGate, StatefulGuard, Scope, UA, and WAF check."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import socket
from ipaddress import IPv4Network, IPv6Network
from pathlib import Path
from typing import Any

import pytest

from clearwing.agent.tools.recon.network_access import declare_network_access
from clearwing.asm.scope import Scope, ScopeEntry
from clearwing.safety.intercept.assessment_ua import (
    AssessmentUAConfig,
    apply_assessment_ua,
    build_waf_receipt,
    strip_ua_on_cross_origin_redirect,
)
from clearwing.safety.intercept.pinned_dialer import (
    DEFAULT_NEVER_CIDRS,
    PinnedDialer,
    TargetApprovalPendingError,
    TargetBlockedError,
    expand_with_nat64,
    is_ip_denied,
)
from clearwing.safety.intercept.stateful_guard import (
    MutationLeaseBusyError,
    StatefulGuardError,
    StatefulTargetGuard,
)
from clearwing.safety.intercept.target_gate import (
    TargetGate,
    extract_declared_targets,
)

# --- PinnedDialer & IP checks ------------------------------------------------


def test_expand_with_nat64_generates_embedded_ipv6_networks() -> None:
    expanded = expand_with_nat64([IPv4Network("169.254.169.254/32"), IPv4Network("127.0.0.0/8")])
    assert IPv4Network("169.254.169.254/32") in expanded
    assert IPv6Network("64:ff9b::169.254.169.254/128") in expanded
    assert IPv6Network("64:ff9b::127.0.0.0/104") in expanded


@pytest.mark.parametrize(
    "ip_str",
    [
        "127.0.0.1",
        "::1",
        "0.0.0.0",
        "::",
        "169.254.169.254",
        "168.63.129.16",
        "100.100.100.200",
        "fd00:ec2::254",
        "fd20:ce::254",
        "fe80::1",
        "224.0.0.1",
        "ff02::1",
        # IPv4-mapped IPv6 bypass attempts
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:168.63.129.16",
        # NAT64 bypass attempts
        "64:ff9b::127.0.0.1",
        "64:ff9b::169.254.169.254",
        "64:ff9b::100.100.100.200",
    ],
)
def test_is_ip_denied_blocks_never_cidrs_even_when_allow_private(ip_str: str) -> None:
    denied, reason = is_ip_denied(
        ip_str,
        never_cidrs=DEFAULT_NEVER_CIDRS,
        allow_private=True,
    )
    assert denied is True, f"Expected {ip_str} to be denied"
    assert reason


@pytest.mark.parametrize(
    "ip_str",
    [
        "10.0.0.5",
        "172.16.0.10",
        "192.168.1.50",
        "::ffff:10.0.0.5",
        "64:ff9b::192.168.1.50",
    ],
)
def test_is_ip_denied_private_ips_respect_allow_private(ip_str: str) -> None:
    denied_default, _ = is_ip_denied(ip_str, never_cidrs=DEFAULT_NEVER_CIDRS, allow_private=False)
    assert denied_default is True

    denied_when_allowed, _ = is_ip_denied(
        ip_str,
        never_cidrs=DEFAULT_NEVER_CIDRS,
        allow_private=True,
    )
    assert denied_when_allowed is False


def test_is_ip_denied_allows_public_ips_and_embedded_public() -> None:
    for ip_str in ("93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946", "::ffff:93.184.216.34"):
        denied, reason = is_ip_denied(ip_str, never_cidrs=DEFAULT_NEVER_CIDRS, allow_private=False)
        assert denied is False
        assert reason == ""


def test_pinned_dialer_resolves_once_and_prefers_ipv4() -> None:
    calls: list[tuple[str, int]] = []

    def fake_resolver(host: str, port: int) -> list[str]:
        calls.append((host, port))
        return ["2606:2800:220:1:248:1893:25c8:1946", "93.184.216.34"]

    dialer = PinnedDialer()
    res = dialer.resolve_and_check("example.com", 443, resolver=fake_resolver)
    assert calls == [("example.com", 443)]
    assert res.pinned_ip == "93.184.216.34"
    assert res.all_ips == ("2606:2800:220:1:248:1893:25c8:1946", "93.184.216.34")
    assert res.host == "example.com"
    assert res.port == 443


def test_pinned_dialer_rejects_mixed_public_and_private_answers() -> None:
    dialer = PinnedDialer()

    def mixed_resolver(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34", "10.0.0.1"]

    with pytest.raises(TargetBlockedError):
        dialer.resolve_and_check("rebind.example.com", 80, resolver=mixed_resolver)

    # Even with allow_private=True, mixed public + metadata must fail
    def metadata_resolver(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34", "64:ff9b::169.254.169.254"]

    with pytest.raises(TargetBlockedError):
        dialer.resolve_and_check(
            "meta.example.com",
            80,
            allow_private=True,
            resolver=metadata_resolver,
        )


def test_pinned_dialer_enforces_allowed_cidrs() -> None:
    dialer = PinnedDialer()

    def resolver(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34"]

    ok = dialer.resolve_and_check(
        "example.com",
        443,
        allowed_cidrs=[IPv4Network("93.184.216.0/24")],
        resolver=resolver,
    )
    assert ok.pinned_ip == "93.184.216.34"

    with pytest.raises(TargetBlockedError):
        dialer.resolve_and_check(
            "example.com",
            443,
            allowed_cidrs=[IPv4Network("198.51.100.0/24")],
            resolver=resolver,
        )


def test_pinned_dialer_check_redirect() -> None:
    dialer = PinnedDialer()
    approved = frozenset({"app.example.com", "*.trusted.example.com"})
    blocked = frozenset({"evil.example.com"})

    dialer.check_redirect(
        "https://app.example.com/login",
        approved_hosts=approved,
        blocked_hosts=blocked,
    )
    dialer.check_redirect(
        "https://api.trusted.example.com/v1",
        approved_hosts=approved,
        blocked_hosts=blocked,
    )

    with pytest.raises(TargetBlockedError):
        dialer.check_redirect(
            "https://evil.example.com/steal",
            approved_hosts=approved,
            blocked_hosts=blocked,
        )

    with pytest.raises(TargetBlockedError):
        dialer.check_redirect(
            "file:///etc/passwd",
            approved_hosts=approved,
            blocked_hosts=blocked,
        )

    with pytest.raises(TargetApprovalPendingError):
        dialer.check_redirect(
            "https://unapproved.example.org/callback",
            approved_hosts=approved,
            blocked_hosts=blocked,
        )


# --- TargetGate --------------------------------------------------------------


def test_extract_declared_targets_performs_zero_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    def _forbid_dns(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("DNS lookup must not be performed during target extraction")

    monkeypatch.setattr(socket, "getaddrinfo", _forbid_dns)
    monkeypatch.setattr(socket, "gethostbyname", _forbid_dns)

    targets = extract_declared_targets(
        "http_request",
        {
            "url": "https://API.Example.com:8443/v1/items",
            "host": "db.internal.example",
            "extra": ["http://198.51.100.10/health", {"cmd": "curl https://sub.example.org/test"}],
        },
    )
    assert targets == [
        "api.example.com",
        "db.internal.example",
        "198.51.100.10",
        "sub.example.org",
    ]


def test_target_gate_evaluate_and_approve() -> None:
    gate = TargetGate(
        approved_hosts={"app.example.com"},
        blocked_hosts={"metadata.google.internal"},
    )

    ok = gate.evaluate("fetch", {"url": "https://app.example.com/index"})
    assert ok.allowed is True
    assert ok.pending_targets == ()
    assert ok.blocked_targets == ()

    pending = gate.evaluate("fetch", {"url": "https://api.example.com/v2"})
    assert pending.allowed is False
    assert pending.pending_targets == ("api.example.com",)
    assert pending.blocked_targets == ()

    blocked = gate.evaluate("fetch", {"url": "http://metadata.google.internal/computeMetadata"})
    assert blocked.allowed is False
    assert blocked.blocked_targets == ("metadata.google.internal",)

    gate.approve_host("api.example.com", note="Operator approved in ticket #42")
    now_ok = gate.evaluate("fetch", {"url": "https://api.example.com/v2"})
    assert now_ok.allowed is True

    with pytest.raises(TargetBlockedError):
        gate.approve_host("metadata.google.internal")


# --- StatefulTargetGuard -----------------------------------------------------


def test_stateful_guard_baseline_and_exclusive_lease() -> None:
    guard = StatefulTargetGuard(lease_ttl_seconds=60.0)

    # Cannot mutate before readonly GET/HEAD visit
    with pytest.raises(StatefulGuardError):
        guard.check_and_acquire_mutation("sess-1", "app.example.com", "worker-a", now=100.0)

    # Record readonly visit for sess-1
    guard.record_readonly_visit("sess-1", "app.example.com")

    # Still blocked for a different session
    with pytest.raises(StatefulGuardError):
        guard.check_and_acquire_mutation("sess-2", "app.example.com", "worker-a", now=100.0)

    # Worker A acquires lease and can renew heartbeat
    guard.check_and_acquire_mutation("sess-1", "app.example.com", "worker-a", now=100.0)
    guard.check_and_acquire_mutation("sess-1", "app.example.com", "worker-a", now=130.0)

    # Worker B is blocked while Worker A holds the lease
    with pytest.raises(MutationLeaseBusyError):
        guard.check_and_acquire_mutation("sess-1", "app.example.com", "worker-b", now=150.0)

    # Worker B cannot release Worker A's lease
    guard.release_lease("sess-1", "app.example.com", "worker-b")
    with pytest.raises(MutationLeaseBusyError):
        guard.check_and_acquire_mutation("sess-1", "app.example.com", "worker-b", now=155.0)

    # After TTL expires (130 + 60 = 190), Worker B can acquire
    guard.check_and_acquire_mutation("sess-1", "app.example.com", "worker-b", now=191.0)

    # Releasing allows Worker A to acquire again immediately
    guard.release_lease("sess-1", "app.example.com", "worker-b")
    guard.check_and_acquire_mutation("sess-1", "app.example.com", "worker-a", now=192.0)


# --- Assessment UA & WAF Receipt ---------------------------------------------


def test_assessment_ua_origin_pinning_and_redirect_strip() -> None:
    cfg = AssessmentUAConfig(
        engagement_ref="ENG-2026-001",
        allowed_origins=frozenset(
            {
                ("https", "app.example.com", 443),
                ("https", "*.wildcard.example.com", 443),  # Wildcards must be ignored
            }
        ),
    )

    # Exact origin match injects UA
    h1 = apply_assessment_ua("https://app.example.com/api", {"Accept": "*/*"}, cfg)
    assert h1["User-Agent"] == "Clearwing-Assessment/1.0 (engagement=ENG-2026-001)"

    # Explicit caller User-Agent is preserved
    h_custom = apply_assessment_ua(
        "https://app.example.com/api",
        {"user-agent": "CustomClient/2.0"},
        cfg,
    )
    assert h_custom["user-agent"] == "CustomClient/2.0"
    assert "User-Agent" not in h_custom

    # Different port or scheme or wildcard host does NOT inject UA
    for url in (
        "http://app.example.com/api",
        "https://app.example.com:8443/api",
        "https://sub.wildcard.example.com/api",
    ):
        h_other = apply_assessment_ua(url, {}, cfg)
        assert "User-Agent" not in h_other

    # Same-origin redirect keeps UA
    same = strip_ua_on_cross_origin_redirect(
        "https://app.example.com/start",
        "https://app.example.com/next",
        h1,
        cfg,
    )
    assert same["User-Agent"] == cfg.header_value()

    # Cross-origin redirect strips assessment UA
    cross = strip_ua_on_cross_origin_redirect(
        "https://app.example.com/start",
        "https://cdn.other.example/asset",
        h1,
        cfg,
    )
    assert "User-Agent" not in cross

    # Cross-origin redirect does NOT strip an unrelated custom UA
    cross_custom = strip_ua_on_cross_origin_redirect(
        "https://app.example.com/start",
        "https://cdn.other.example/asset",
        {"User-Agent": "Mozilla/5.0"},
        cfg,
    )
    assert cross_custom["User-Agent"] == "Mozilla/5.0"


def test_build_waf_receipt_hashes_url_and_request_id() -> None:
    url = "https://app.example.com/secret?token=abc123"
    req_id = "req-998877"
    receipt = build_waf_receipt("post", url, req_id)

    assert receipt["method"] == "POST"
    assert receipt["url_sha256"] == hashlib.sha256(url.encode("utf-8")).hexdigest()
    assert receipt["request_id_sha256"] == hashlib.sha256(req_id.encode("utf-8")).hexdigest()
    assert "secret" not in json.dumps(receipt)
    assert req_id not in json.dumps(receipt)

    no_id = build_waf_receipt("GET", url, None)
    assert no_id["request_id_sha256"] == ""


# --- scripts/assessment_waf_check.py -----------------------------------------


def _load_waf_check_module() -> Any:
    script_path = Path(__file__).resolve().parent.parent / "scripts" / "assessment_waf_check.py"
    spec = importlib.util.spec_from_file_location("assessment_waf_check", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_assessment_waf_check_cli_reconciliation(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mod = _load_waf_check_module()

    r1 = build_waf_receipt("GET", "https://app.example.com/1", "req-1")
    r2 = build_waf_receipt("POST", "https://app.example.com/2", "req-2")
    r3 = build_waf_receipt("GET", "https://app.example.com/3", "req-unmatched")
    r4 = build_waf_receipt("GET", "https://app.example.com/4", None)

    receipts_file = tmp_path / "receipts.jsonl"
    receipts_file.write_text(
        "\n".join(json.dumps(r) for r in (r1, r2, r3, r4)) + "\n",
        encoding="utf-8",
    )

    waf_entries = [
        {"request_id_sha256": r1["request_id_sha256"], "action": "ALLOW"},
        {"X-Request-ID": "req-2", "action": "BLOCK"},
        {"request_id": "req-other-client", "action": "ALLOW"},
    ]
    waf_file = tmp_path / "waf.jsonl"
    waf_file.write_text(
        "\n".join(json.dumps(w) for w in waf_entries) + "\n",
        encoding="utf-8",
    )

    rc = mod.main(["--receipts", str(receipts_file), "--waf-logs", str(waf_file), "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out == {
        "matched": 2,
        "receipts_missing_request_id": 1,
        "total_receipts": 4,
        "total_waf_entries": 3,
        "unmatched_receipts": 2,
        "unmatched_waf_entries": 1,
    }


# --- Operator-Approved Scope -------------------------------------------------


def test_scope_egress_requires_operator_approval() -> None:
    # Default scope has approved_by_operator=False
    scope = Scope(name="acme", domains=["acme.com"], exclusions=["legacy.acme.com"])
    assert scope.in_scope("api.acme.com") is True
    assert scope.is_egress_approved("api.acme.com") is False

    # Pending entry does not grant egress
    scope.add_entry("api.acme.com", approved_by_operator=False, reason="pending")
    assert scope.is_egress_approved("api.acme.com") is False

    # Approved entry grants egress (including URLs and subdomains)
    scope.add_entry("api.acme.com", approved_by_operator=True, reason="approved")
    assert scope.is_egress_approved("https://api.acme.com/v1") is True
    assert scope.is_egress_approved("v2.api.acme.com") is True
    assert scope.is_egress_approved("other.acme.com") is False

    # Exclusions always override approval
    approved_scope = Scope(
        name="acme_ok",
        domains=["acme.com"],
        cidrs=["198.51.100.0/24"],
        exclusions=["legacy.acme.com"],
        approved_by_operator=True,
    )
    assert approved_scope.is_egress_approved("app.acme.com") is True
    assert approved_scope.is_egress_approved("198.51.100.42") is True
    assert approved_scope.is_egress_approved("legacy.acme.com") is False
    assert approved_scope.is_egress_approved("db.legacy.acme.com") is False


def test_scope_from_config_loads_entries_and_approval() -> None:
    section = {
        "scopes": {
            "acme": {
                "domains": ["acme.com"],
                "approved_by_operator": False,
                "entries": [
                    {"target": "staging.acme.com", "approved_by_operator": True, "reason": "ok"},
                    {"target": "prod.acme.com", "approved_by_operator": False, "reason": "wait"},
                ],
            }
        }
    }
    scope = Scope.from_config("acme", section)
    assert scope.approved_by_operator is False
    assert len(scope.entries) == 2
    assert isinstance(scope.entries[0], ScopeEntry)
    assert scope.is_egress_approved("staging.acme.com") is True
    assert scope.is_egress_approved("prod.acme.com") is False


# --- declare_network_access tool ---------------------------------------------


def test_declare_network_access_records_pending_without_dns(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _forbid_net(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("declare_network_access must not perform DNS or network calls")

    monkeypatch.setattr(socket, "getaddrinfo", _forbid_net)
    monkeypatch.setattr(socket, "create_connection", _forbid_net)

    jsonl_store = tmp_path / "requests.jsonl"
    msg = declare_network_access(
        "api.partner.example",
        "Verify SSO redirect callback",
        scope_store_path=str(jsonl_store),
    )
    assert "approved_by_operator=False" in msg
    lines = jsonl_store.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    entry = json.loads(lines[0])
    assert entry["target"] == "api.partner.example"
    assert entry["reason"] == "Verify SSO redirect callback"
    assert entry["approved_by_operator"] is False
    assert entry["status"] == "pending_operator_approval"

    json_store = tmp_path / "requests.json"
    declare_network_access(
        "198.51.100.0/24",
        "Inspect staging API subnet",
        scope_store_path=str(json_store),
    )
    entries = json.loads(json_store.read_text(encoding="utf-8"))
    assert len(entries) == 1
    assert entries[0]["target"] == "198.51.100.0/24"
    assert entries[0]["approved_by_operator"] is False
