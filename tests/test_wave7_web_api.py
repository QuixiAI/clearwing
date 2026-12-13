"""Unit tests for Wave 7C Web API security, SSE outbox, mentions, Asset DSL, and console UI."""

from __future__ import annotations

import base64
import json
import os
import stat
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from clearwing.asm.assets import Asset, AssetStore
from clearwing.safety.isolation import IsolationProbeResult
from clearwing.traffic.store import TrafficStore
from clearwing.ui.web.app import CSP_POLICY, HSTS_VALUE, create_app
from clearwing.ui.web.asset_dsl import AssetQueryError, compile_asset_dsl
from clearwing.ui.web.auth import (
    JWTError,
    LoginRateLimiter,
    PermissionRegistrationError,
    PermissionRegistry,
    RoutePermission,
    SetupTokenManager,
    hash_password,
    issue_jwt,
    load_or_create_jwt_key,
    validate_password,
    verify_jwt,
    verify_password,
)
from clearwing.ui.web.mentions import ChatMention, parse_chat_mentions
from clearwing.ui.web.sse import ActivityEvent, ActivityOutbox, SSEBroadcaster

API_KEY = "wave7c-secret-api-key"
API_HEADERS = {"X-API-Key": API_KEY}


# ---------------------------------------------------------------------------
# 1. PermissionRegistry (fail-closed)
# ---------------------------------------------------------------------------


class TestPermissionRegistry:
    def test_assert_all_routes_registered_passes_on_create_app(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setenv("CLEARWING_WEB_API_KEY", API_KEY)
        app = create_app(state_dir=tmp_path / "web")
        app.state.permissions.assert_all_routes_registered(app)
        assert (
            app.state.permissions.get_permission("/api/health", "GET")
            == RoutePermission.PUBLIC
        )
        assert (
            app.state.permissions.get_permission("/api/sessions", "GET")
            == RoutePermission.AUTHENTICATED
        )
        assert (
            app.state.permissions.get_permission("/api/operate", "POST")
            == RoutePermission.ADMIN
        )

    def test_unregistered_api_route_raises_fail_closed(self) -> None:
        app = FastAPI()
        registry = PermissionRegistry()

        @app.get("/api/health")
        async def _health() -> dict[str, str]:
            return {"status": "ok"}

        @app.get("/api/unprotected-leak")
        async def _leak() -> dict[str, str]:
            return {"secret": "oops"}

        registry.register("/api/health", RoutePermission.PUBLIC, methods=["GET"])
        with pytest.raises(PermissionRegistrationError, match="/api/unprotected-leak"):
            registry.assert_all_routes_registered(app)


# ---------------------------------------------------------------------------
# 2. Stdlib HS256 JWT & key management
# ---------------------------------------------------------------------------


class TestJwtAndKeys:
    def test_jwt_key_created_0600_and_never_overwritten(self, tmp_path: Path) -> None:
        key1 = load_or_create_jwt_key(tmp_path)
        key_path = tmp_path / "jwt.key"
        assert len(key1) == 32
        mode = stat.S_IMODE(key_path.stat().st_mode)
        assert mode == 0o600

        key2 = load_or_create_jwt_key(tmp_path)
        assert key2 == key1

    def test_jwt_key_rejects_symlink(self, tmp_path: Path) -> None:
        if not hasattr(os, "O_NOFOLLOW"):
            pytest.skip("O_NOFOLLOW not available on this platform")
        target = tmp_path / "real.key"
        target.write_bytes(b"x" * 32)
        (tmp_path / "jwt.key").symlink_to(target)
        with pytest.raises(OSError):
            load_or_create_jwt_key(tmp_path)

    def test_issue_and_verify_jwt_claims_and_revocation(self, tmp_path: Path) -> None:
        key = load_or_create_jwt_key(tmp_path)
        token = issue_jwt(
            "operator",
            key=key,
            password_version=2,
            role="admin",
            ttl_seconds=60.0,
            now=1000.0,
        )
        claims = verify_jwt(token, key=key, expected_password_version=2, now=1010.0)
        assert claims["sub"] == "operator"
        assert claims["pv"] == 2
        assert claims["role"] == "admin"
        assert isinstance(claims["jti"], str) and len(claims["jti"]) == 32

        # Password version rotation revokes active token
        with pytest.raises(JWTError, match="password version"):
            verify_jwt(token, key=key, expected_password_version=3, now=1010.0)

        # JTI revocation list
        with pytest.raises(JWTError, match="revoked"):
            verify_jwt(
                token,
                key=key,
                expected_password_version=2,
                revoked_jtis={claims["jti"]},
                now=1010.0,
            )

        # Expiration check
        with pytest.raises(JWTError, match="expired"):
            verify_jwt(token, key=key, expected_password_version=2, now=1060.0)

        # Wrong key fails
        with pytest.raises(JWTError, match="signature"):
            verify_jwt(token, key=b"b" * 32, now=1010.0)

    def test_jwt_rejects_alg_none(self, tmp_path: Path) -> None:
        key = load_or_create_jwt_key(tmp_path)
        h = base64.urlsafe_b64encode(json.dumps({"alg": "none"}).encode()).rstrip(b"=").decode()
        p = (
            base64.urlsafe_b64encode(
                json.dumps({"sub": "a", "exp": 9999999999, "jti": "1", "pv": 1}).encode()
            )
            .rstrip(b"=")
            .decode()
        )
        with pytest.raises(JWTError, match="Unsupported JWT algorithm"):
            verify_jwt(f"{h}.{p}.", key=key)


# ---------------------------------------------------------------------------
# 3. LoginRateLimiter & SetupTokenManager
# ---------------------------------------------------------------------------


class TestRateLimiterAndSetup:
    def test_rate_limiter_ignores_xff_from_untrusted_peer(self) -> None:
        limiter = LoginRateLimiter(
            max_attempts=2,
            window_seconds=60.0,
            trusted_proxies=("10.0.0.1",),
        )
        assert limiter.resolve_client_ip("203.0.113.5", "198.51.100.9") == "203.0.113.5"
        assert limiter.record_attempt("203.0.113.5", "198.51.100.1", now=100.0) is True
        assert limiter.record_attempt("203.0.113.5", "198.51.100.2", now=101.0) is True
        # Spoofed XFF does not bypass per-IP bucket
        assert limiter.record_attempt("203.0.113.5", "198.51.100.3", now=102.0) is False
        assert limiter.retry_after("203.0.113.5", now=102.0) == pytest.approx(58.0)
        # Window expires
        assert limiter.record_attempt("203.0.113.5", now=161.0) is True

    def test_rate_limiter_honors_xff_from_trusted_proxy_cidr(self) -> None:
        limiter = LoginRateLimiter(
            max_attempts=1,
            window_seconds=60.0,
            trusted_proxies=("10.0.0.0/24",),
        )
        assert limiter.resolve_client_ip("10.0.0.5", "198.51.100.7") == "198.51.100.7"
        assert limiter.record_attempt("10.0.0.5", "198.51.100.7", now=10.0) is True
        assert limiter.record_attempt("10.0.0.5", "198.51.100.7", now=11.0) is False
        # Distinct client behind same trusted proxy is still allowed
        assert limiter.record_attempt("10.0.0.5", "198.51.100.8", now=11.0) is True

    def test_password_validation_and_pbkdf2(self) -> None:
        with pytest.raises(ValueError, match="at least 12"):
            validate_password("short-pass")
        with pytest.raises(ValueError, match="at most 72"):
            validate_password("a" * 73)
        # 25 3-byte UTF-8 chars = 75 bytes > 72 bytes
        with pytest.raises(ValueError, match="at most 72"):
            validate_password("\u20ac" * 25)

        hashed = hash_password("correct-horse-battery-staple", iterations=5_000)
        assert hashed.startswith("pbkdf2_sha256$5000$")
        assert verify_password("correct-horse-battery-staple", hashed) is True
        assert verify_password("wrong-password-12345", hashed) is False

    def test_setup_token_one_time_and_password_rotation(self, tmp_path: Path) -> None:
        mgr = SetupTokenManager(state_dir=tmp_path, iterations=5_000)
        assert mgr.is_configured is False
        token = mgr.setup_token
        assert token is not None

        with pytest.raises(PermissionError):
            mgr.complete_setup("wrong-token", "valid-password-1234")

        pv = mgr.complete_setup(token, "valid-password-1234", username="alice")
        assert pv == 1
        assert mgr.is_configured is True
        assert mgr.setup_token is None
        assert mgr.authenticate("alice", "valid-password-1234") is True
        assert mgr.authenticate("alice", "wrong-password-1234") is False

        with pytest.raises(RuntimeError, match="already"):
            mgr.complete_setup(token, "another-password-1234")

        new_pv = mgr.change_password("valid-password-1234", "rotated-password-5678")
        assert new_pv == 2
        assert mgr.authenticate("alice", "rotated-password-5678") is True


# ---------------------------------------------------------------------------
# 4. ActivityOutbox + SSEBroadcaster
# ---------------------------------------------------------------------------


class TestSseAndOutbox:
    def test_outbox_wal_persistence_and_retry_queue(self, tmp_path: Path) -> None:
        outbox = ActivityOutbox(tmp_path / "outbox.db", max_attempts=3)
        try:
            mode_row = outbox._conn.execute("PRAGMA journal_mode").fetchone()
            assert mode_row is not None
            assert str(mode_row[0]).lower() == "wal"

            ev1 = outbox.append("s1", "tool_start", {"tool": "nmap"})
            ev2 = outbox.append("s1", "tool_result", {"ok": True})
            assert ev2.event_id > ev1.event_id
            assert ev1.format_sse() == (
                f'id: {ev1.event_id}\nevent: tool_start\ndata: {{"tool":"nmap"}}\n\n'
            )

            # Enqueue a failed write and drain it transactionally
            outbox.enqueue_retry("s1", "recovered", {"retry": True}, error="busy")
            assert outbox.pending_retry_count() == 1
            flushed = outbox.drain_retries()
            assert len(flushed) == 1
            assert flushed[0].kind == "recovered"
            assert outbox.pending_retry_count() == 0

            # Catch-up since ev1 returns ev2 and recovered
            since_ev1 = outbox.since("s1", ev1.event_id)
            assert [e.kind for e in since_ev1] == ["tool_result", "recovered"]

            # Poison row exceeding max_attempts is dropped
            outbox._conn.execute(
                "INSERT INTO activity_outbox_retry "
                "(session_id, kind, payload_json, created_at, attempts, last_error) "
                "VALUES ('s1', 'bad', '{not-json', 0.0, 3, 'corrupt')"
            )
            outbox._conn.commit()
            assert outbox.pending_retry_count() == 1
            assert outbox.drain_retries() == []
            assert outbox.pending_retry_count() == 0
        finally:
            outbox.close()

    @pytest.mark.asyncio
    async def test_sse_broadcaster_evicts_slow_consumer_and_catches_up(
        self, tmp_path: Path
    ) -> None:
        outbox = ActivityOutbox(tmp_path / "sse.db")
        try:
            broadcaster = SSEBroadcaster(outbox=outbox, max_queue_size=2)
            slow_q = broadcaster.register_queue("sess-1")
            assert broadcaster.subscriber_count("sess-1") == 1

            e1 = broadcaster.publish("sess-1", "step", {"n": 1})
            broadcaster.publish("sess-1", "step", {"n": 2})
            # 3rd event overflows slow_q (size 2) -> evicts slow consumer without blocking
            e3 = broadcaster.publish("sess-1", "step", {"n": 3})

            assert broadcaster.evicted_count == 1
            assert broadcaster.subscriber_count("sess-1") == 0
            assert slow_q.qsize() <= 2

            # Reconnect with Last-Event-ID = e1.event_id to catch up e2 and e3 from SQLite
            frames: list[str] = []
            async for frame in broadcaster.subscribe(
                "sess-1", last_event_id=e1.event_id, once=True
            ):
                frames.append(frame)

            assert len(frames) == 2
            assert f"id: {e3.event_id}\n" in frames[-1]
        finally:
            outbox.close()

    def test_activity_event_dataclass_fields(self) -> None:
        ev = ActivityEvent(
            event_id=7,
            session_id="abc",
            kind="finding",
            payload={"id": 12},
            created_at=1234.5,
        )
        assert ev.format_sse() == 'id: 7\nevent: finding\ndata: {"id":12}\n\n'


# ---------------------------------------------------------------------------
# 5. Structured @[kind#id] Mentions
# ---------------------------------------------------------------------------


class TestMentions:
    def test_parse_valid_mentions(self) -> None:
        text = "Check @[finding#12] on @[asset#5], @[endpoint#9], and @[session#abc-1]."
        mentions = parse_chat_mentions(text)
        assert mentions == [
            ChatMention("finding", "12"),
            ChatMention("asset", "5"),
            ChatMention("endpoint", "9"),
            ChatMention("session", "abc-1"),
        ]

    def test_rejects_unknown_kind_excess_count_and_validator_failure(self) -> None:
        with pytest.raises(ValueError, match="Unsupported mention kind"):
            parse_chat_mentions("Look at @[secret#1]")

        too_many = " ".join(f"@[finding#{i}]" for i in range(11))
        with pytest.raises(ValueError, match="Too many mentions"):
            parse_chat_mentions(too_many, max_mentions=10)

        with pytest.raises(ValueError, match="Unknown mention reference"):
            parse_chat_mentions(
                "Inspect @[finding#99]",
                validator_fn=lambda m: m.record_id == "12",
            )


# ---------------------------------------------------------------------------
# 6. Asset DSL compiler
# ---------------------------------------------------------------------------


class TestAssetDsl:
    def test_compile_valid_queries(self) -> None:
        q = compile_asset_dsl("type:subdomain status:active value:*.example.com -source:manual")
        assert "asset_type = ?" in q.where_sql
        assert "status = ?" in q.where_sql
        assert "value LIKE ?" in q.where_sql
        assert "source != ?" in q.where_sql
        assert q.params == ("subdomain", "active", "%.example.com", "manual")

    def test_rejects_unknown_fields_and_bad_syntax(self) -> None:
        with pytest.raises(AssetQueryError, match="Unknown Asset DSL field"):
            compile_asset_dsl("password:secret")
        with pytest.raises(AssetQueryError, match="quoting"):
            compile_asset_dsl('value:"unclosed')
        with pytest.raises(AssetQueryError, match="operator"):
            compile_asset_dsl("type:host AND")


# ---------------------------------------------------------------------------
# 7. Full FastAPI Integration (Security Headers, Fail-Closed Auth, Endpoints, UI)
# ---------------------------------------------------------------------------


class TestWebApiWave7C:
    def test_security_headers_and_conditional_hsts(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setenv("CLEARWING_WEB_API_KEY", API_KEY)
        monkeypatch.setenv("CLEARWING_TRUSTED_PROXIES", "127.0.0.1")
        app = create_app(
            state_dir=tmp_path / "web",
            isolation_result=IsolationProbeResult(passed=False, degraded=True),
        )
        client = TestClient(app)

        resp = client.get("/api/health")
        assert resp.status_code == 200
        assert resp.json()["isolation_status"] == "degraded"
        assert resp.headers["x-content-type-options"] == "nosniff"
        assert resp.headers["referrer-policy"] == "same-origin"
        assert resp.headers["x-frame-options"] == "SAMEORIGIN"
        assert resp.headers["content-security-policy"] == CSP_POLICY
        assert "img-src 'self' data: blob:" in resp.headers["content-security-policy"]
        assert resp.headers["cross-origin-opener-policy"] == "same-origin"
        assert resp.headers["cross-origin-resource-policy"] == "same-origin"
        assert "strict-transport-security" not in resp.headers

        # HTTPS scheme enables HSTS
        https_client = TestClient(app, base_url="https://testserver")
        https_resp = https_client.get("/api/health")
        assert https_resp.headers["strict-transport-security"] == HSTS_VALUE

    def test_fail_closed_auth_and_setup_login_jwt_flow(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.delenv("CLEARWING_WEB_API_KEY", raising=False)
        app = create_app(
            state_dir=tmp_path / "web",
            isolation_result=IsolationProbeResult(passed=True, degraded=False),
        )
        client = TestClient(app)

        # Public health works
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["isolation_status"] == "ok"

        # Protected endpoints fail closed without credentials
        for method, path, body in [
            ("GET", "/api/sessions", None),
            ("GET", "/api/metrics", None),
            ("GET", "/api/sessions/s1/events?once=true", None),
            ("POST", "/api/sessions/s1/btw", {"question": "hi"}),
            ("POST", "/api/traffic/ingest", {"exchanges": []}),
            ("POST", "/api/assets/search", {"query": ""}),
            ("POST", "/api/mentions/validate", {"text": "@[finding#1]"}),
        ]:
            if method == "GET":
                r = client.get(path)
            else:
                r = client.post(path, json=body)
            assert r.status_code == 401, f"{method} {path} should require auth"

        # Complete first-boot setup -> receive HS256 JWT
        setup_token = app.state.setup_manager.setup_token
        assert setup_token is not None
        setup_resp = client.post(
            "/api/auth/setup",
            json={
                "setup_token": setup_token,
                "username": "operator",
                "password": "super-secure-password-123",
            },
        )
        assert setup_resp.status_code == 200
        jwt_token = setup_resp.json()["access_token"]
        bearer = {"Authorization": f"Bearer {jwt_token}"}

        # Login endpoint issues a valid JWT too
        login_resp = client.post(
            "/api/auth/login",
            json={"username": "operator", "password": "super-secure-password-123"},
        )
        assert login_resp.status_code == 200
        assert "access_token" in login_resp.json()

        # Authenticated mention validation works with Bearer JWT
        m_resp = client.post(
            "/api/mentions/validate",
            json={"text": "Check @[finding#12] and @[asset#5]"},
            headers=bearer,
        )
        assert m_resp.status_code == 200
        assert m_resp.json()["count"] == 2

        # Password rotation revokes previously issued JWT
        app.state.setup_manager.change_password(
            "super-secure-password-123", "brand-new-password-456"
        )
        revoked_resp = client.post(
            "/api/mentions/validate",
            json={"text": "@[finding#12]"},
            headers=bearer,
        )
        assert revoked_resp.status_code == 401

    def test_login_rate_limiting_returns_429(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.delenv("CLEARWING_WEB_API_KEY", raising=False)
        app = create_app(state_dir=tmp_path / "web")
        app.state.rate_limiter = LoginRateLimiter(max_attempts=2, window_seconds=300.0)
        client = TestClient(app)

        assert (
            client.post("/api/auth/login", json={"username": "admin", "password": "wrong"}).status_code
            == 401
        )
        assert (
            client.post("/api/auth/login", json={"username": "admin", "password": "wrong"}).status_code
            == 401
        )
        r3 = client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
        assert r3.status_code == 429
        assert "retry-after" in r3.headers

    def test_sse_header_only_auth_and_last_event_id_catchup(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setenv("CLEARWING_WEB_API_KEY", API_KEY)
        app = create_app(state_dir=tmp_path / "web")
        client = TestClient(app)

        # Query-string API key must NOT authenticate SSE
        q_resp = client.get(f"/api/sessions/s1/events?api_key={API_KEY}&once=true")
        assert q_resp.status_code == 401

        # Publish events via /btw and broadcaster
        btw_resp = client.post(
            "/api/sessions/s1/btw",
            json={"question": "Why is @[finding#42] critical?"},
            headers=API_HEADERS,
        )
        assert btw_resp.status_code == 200
        ev1_id = btw_resp.json()["event_id"]

        ev2 = app.state.sse_broadcaster.publish("s1", "tool_done", {"tool": "ffuf"})

        # Catch up from ev1_id -> receives only ev2
        sse_resp = client.get(
            "/api/sessions/s1/events?once=true",
            headers={**API_HEADERS, "Last-Event-ID": str(ev1_id)},
        )
        assert sse_resp.status_code == 200
        assert "text/event-stream" in sse_resp.headers["content-type"]
        assert f"id: {ev2.event_id}\n" in sse_resp.text
        assert "event: tool_done\n" in sse_resp.text
        assert f"id: {ev1_id}\n" not in sse_resp.text

    def test_traffic_ingest_and_assets_search(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setenv("CLEARWING_WEB_API_KEY", API_KEY)
        traffic_store = TrafficStore(tmp_path / "traffic.db", tmp_path / "traffic_blobs")
        asset_db = tmp_path / "assets.db"
        store = AssetStore(path=asset_db)
        try:
            store.record_observations(
                "acme.test",
                [
                    Asset(
                        scope="acme.test",
                        asset_type="subdomain",
                        value="api.acme.test",
                        source="subfinder",
                    ),
                    Asset(
                        scope="acme.test",
                        asset_type="port",
                        value="api.acme.test:443/tcp",
                        source="nmap",
                    ),
                ],
            )
        finally:
            store.close()

        app = create_app(
            state_dir=tmp_path / "web",
            traffic_store=traffic_store,
            asset_store_path=asset_db,
        )
        client = TestClient(app)

        # Traffic ingest
        ingest_resp = client.post(
            "/api/traffic/ingest",
            json={
                "exchanges": [
                    {
                        "method": "GET",
                        "url": "https://api.acme.test/v1/users",
                        "response_status": 200,
                        "source": "chrome-extension",
                    }
                ]
            },
            headers=API_HEADERS,
        )
        assert ingest_resp.status_code == 200
        assert ingest_resp.json()["ingested"] == 1

        # Asset DSL search
        search_resp = client.post(
            "/api/assets/search",
            json={"query": "type:subdomain value:*.acme.test", "scope": "acme.test"},
            headers=API_HEADERS,
        )
        assert search_resp.status_code == 200
        data = search_resp.json()
        assert data["count"] == 1
        assert data["results"][0]["value"] == "api.acme.test"

        # Invalid DSL field returns 400
        bad_resp = client.post(
            "/api/assets/search",
            json={"query": "nonexistent_field:foo"},
            headers=API_HEADERS,
        )
        assert bad_resp.status_code == 400

        traffic_store.close()

    def test_console_ui_zero_cdn_and_fetch_sse(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setenv("CLEARWING_WEB_API_KEY", API_KEY)
        app = create_app(state_dir=tmp_path / "web")
        client = TestClient(app)

        resp = client.get("/")
        assert resp.status_code == 200
        html = resp.text
        assert "cdn.jsdelivr.net" not in html
        assert "unpkg.com" not in html
        assert "fonts.googleapis.com" not in html
        assert 'redirect: "error"' in html
        assert "Last-Event-ID" in html
        assert "Shared Browser" in html
        assert "/btw" in html
        assert "Asset DSL" in html
        assert "isolation-banner" in html
