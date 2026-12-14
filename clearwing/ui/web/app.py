"""FastAPI web UI backend for Clearwing."""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Any

from fastapi import (
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Request,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.types import ASGIApp, Message, Receive, Scope, Send

import clearwing.data.memory as memory_data
import clearwing.observability.telemetry as telemetry
from clearwing.agent.graph import create_agent
from clearwing.agent.operator import OperatorAgent, OperatorConfig
from clearwing.agent.runtime import Command
from clearwing.asm.assets import AssetStore
from clearwing.core.config import clearwing_home
from clearwing.core.events import EventBus, EventType
from clearwing.observability import MetricsCollector
from clearwing.observability.integration import ObservabilityIntegration
from clearwing.safety.isolation import IsolationProbeResult, run_isolation_self_test
from clearwing.traffic.ingest import ingest_external_exchanges
from clearwing.traffic.store import TrafficStore
from clearwing.ui.web.asset_dsl import AssetQueryError, execute_asset_search
from clearwing.ui.web.auth import (
    JWTError,
    LoginRateLimiter,
    PermissionRegistry,
    RoutePermission,
    SetupTokenManager,
    is_trusted_proxy,
    issue_jwt,
    load_or_create_jwt_key,
    trusted_proxies_from_env,
    verify_jwt,
)
from clearwing.ui.web.mentions import parse_chat_mentions
from clearwing.ui.web.sse import ActivityOutbox, SSEBroadcaster

logger = logging.getLogger(__name__)

CSP_POLICY = (
    "default-src 'self'; "
    "frame-ancestors 'self'; "
    "img-src 'self' data: blob:; "
    "style-src 'self' 'unsafe-inline'; "
    "script-src 'self' 'unsafe-inline'"
)

HSTS_VALUE = "max-age=31536000; includeSubDomains"

STATIC_SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"same-origin"),
    (b"x-frame-options", b"SAMEORIGIN"),
    (b"content-security-policy", CSP_POLICY.encode("ascii")),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
)


class SecurityHeadersMiddleware:
    """Two-layer ASGI middleware injecting hardened security headers and conditional HSTS."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        trusted_proxies: tuple[str, ...] = (),
    ) -> None:
        self.app = app
        self._trusted_proxies = trusted_proxies

    def _is_https_request(self, scope: Scope) -> bool:
        if scope.get("scheme") == "https":
            return True
        client = scope.get("client")
        peer_ip = str(client[0]) if client and len(client) >= 1 else ""
        if not is_trusted_proxy(peer_ip, self._trusted_proxies):
            return False
        for raw_name, raw_val in scope.get("headers", []):
            if raw_name.lower() == b"x-forwarded-proto":
                proto = bytes(raw_val).decode("latin-1").split(",")[0].strip().lower()
                return proto == "https"
        return False

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        include_hsts = self._is_https_request(scope)

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                existing = {name.lower() for name, _ in headers}
                for name, value in STATIC_SECURITY_HEADERS:
                    if name not in existing:
                        headers.append((name, value))
                if include_hsts and b"strict-transport-security" not in existing:
                    headers.append((b"strict-transport-security", HSTS_VALUE.encode("ascii")))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)


def _make_session_store() -> Any:
    return memory_data.SessionStore()


def _make_cost_tracker() -> Any:
    return telemetry.CostTracker()


def _cors_origins() -> list[str]:
    raw = os.environ.get("CLEARWING_WEB_CORS_ORIGINS", "")
    return [o.strip() for o in raw.split(",") if o.strip()]


def _default_state_dir() -> Path:
    env_dir = os.environ.get("CLEARWING_WEB_STATE_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    return clearwing_home() / "web"


def _allow_unauthenticated_reads() -> bool:
    return os.environ.get("CLEARWING_WEB_ALLOW_UNAUTHENTICATED_READS", "0").strip() == "1"


def _client_peer_ip(request: Request) -> str:
    if request.client is not None and request.client.host:
        return request.client.host
    return "unknown"


def _extract_bearer(authorization: str | None) -> str | None:
    if not authorization:
        return None
    parts = authorization.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token or None


def create_app(
    *,
    state_dir: Path | None = None,
    traffic_store: TrafficStore | None = None,
    asset_store_path: Path | None = None,
    isolation_result: IsolationProbeResult | None = None,
) -> FastAPI:
    """Create and configure the FastAPI application with fail-closed permissions."""
    app = FastAPI(
        title="Clearwing API",
        description="REST and WebSocket API for the Clearwing penetration testing agent",
        version="2.0.0",
    )

    resolved_state_dir = state_dir if state_dir is not None else _default_state_dir()
    resolved_state_dir.mkdir(parents=True, exist_ok=True)
    trusted_proxies = trusted_proxies_from_env()

    jwt_key = load_or_create_jwt_key(resolved_state_dir)
    jwt_key_path = resolved_state_dir / "jwt.key"
    setup_manager = SetupTokenManager(state_dir=resolved_state_dir)
    rate_limiter = LoginRateLimiter(
        max_attempts=10,
        window_seconds=300.0,
        trusted_proxies=trusted_proxies,
    )
    outbox = ActivityOutbox(resolved_state_dir / "activity_outbox.db")
    broadcaster = SSEBroadcaster(outbox=outbox)
    permissions = PermissionRegistry()

    probe_result = (
        isolation_result
        if isolation_result is not None
        else run_isolation_self_test(protected_paths=[jwt_key_path], fail_closed=False)
    )

    app.state.permissions = permissions
    app.state.setup_manager = setup_manager
    app.state.rate_limiter = rate_limiter
    app.state.activity_outbox = outbox
    app.state.sse_broadcaster = broadcaster
    app.state.jwt_key = jwt_key
    app.state.isolation_result = probe_result

    app.add_middleware(
        CORSMiddleware,
        allow_origins=_cors_origins(),
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.add_middleware(SecurityHeadersMiddleware, trusted_proxies=trusted_proxies)

    # Auto-wire standard OTLP tracing when configured and flush the SDK batch
    # processor on graceful shutdown so nothing gets dropped.
    _obs = ObservabilityIntegration.bootstrap_from_env()

    @app.on_event("shutdown")
    def _shutdown_resources() -> None:
        if _obs is not None:
            _obs.disconnect()
        outbox.close()

    # ---------------------------------------------------------------
    # Authentication & Authorization helpers (fail-closed)
    # ---------------------------------------------------------------

    _api_key = os.environ.get("CLEARWING_WEB_API_KEY")
    _allow_unauth_reads = _allow_unauthenticated_reads()
    _traffic_store = traffic_store

    def _get_traffic_store() -> TrafficStore:
        nonlocal _traffic_store
        if _traffic_store is None:
            _traffic_store = TrafficStore(
                resolved_state_dir / "traffic.db",
                resolved_state_dir / "traffic_blobs",
            )
        return _traffic_store

    def _verify_credentials(
        x_api_key: str | None,
        authorization: str | None,
    ) -> dict[str, Any] | None:
        if _api_key and x_api_key is not None and hmac.compare_digest(x_api_key, _api_key):
            return {"sub": "api-key", "role": "admin", "auth_type": "api_key"}

        bearer = _extract_bearer(authorization)
        if bearer is not None:
            try:
                claims = verify_jwt(
                    bearer,
                    key=jwt_key,
                    expected_password_version=setup_manager.password_version,
                )
                return {
                    "sub": str(claims.get("sub", "")),
                    "role": str(claims.get("role", "authenticated")),
                    "auth_type": "jwt",
                    "claims": claims,
                }
            except JWTError:
                return None
        return None

    def require_authenticated(
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        principal = _verify_credentials(x_api_key, authorization)
        if principal is not None:
            return principal
        raise HTTPException(status_code=401, detail="Invalid or missing credentials")

    def require_read_auth(
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        principal = _verify_credentials(x_api_key, authorization)
        if principal is not None:
            return principal
        if _allow_unauth_reads and not _api_key and not setup_manager.is_configured:
            return {"sub": "anonymous", "role": "read", "auth_type": "none"}
        raise HTTPException(status_code=401, detail="Invalid or missing credentials")

    def require_admin(
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        principal = _verify_credentials(x_api_key, authorization)
        if principal is None:
            raise HTTPException(status_code=401, detail="Invalid or missing credentials")
        if principal.get("role") != "admin":
            raise HTTPException(status_code=403, detail="Admin privileges required")
        return principal

    def require_operator_ready() -> None:
        if not _api_key and not setup_manager.is_configured:
            raise HTTPException(
                status_code=503,
                detail="Operator API disabled: CLEARWING_WEB_API_KEY is not set",
            )

    def _ws_authorized(websocket: WebSocket) -> bool:
        if not _api_key and not setup_manager.is_configured:
            return False
        x_api_key = websocket.headers.get("x-api-key") or websocket.query_params.get("api_key")
        authorization = websocket.headers.get("authorization")
        principal = _verify_credentials(x_api_key, authorization)
        return principal is not None and principal.get("role") == "admin"

    # Serve the single-page frontend
    _static_dir = Path(__file__).parent / "static"

    permissions.register("/", RoutePermission.PUBLIC, methods=["GET"])

    @app.get("/")
    async def index() -> FileResponse:
        return FileResponse(_static_dir / "index.html")

    permissions.register("/static", RoutePermission.PUBLIC)
    app.mount("/static", StaticFiles(directory=str(_static_dir)), name="static")

    # In-memory session registry
    _sessions: dict[str, dict[str, Any]] = {}

    # ---------------------------------------------------------------
    # Public Health & Auth endpoints
    # ---------------------------------------------------------------

    permissions.register("/api/health", RoutePermission.PUBLIC, methods=["GET"])

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "clearwing",
            "isolation_status": "ok" if probe_result.passed else "degraded",
            "auth_configured": bool(_api_key or setup_manager.is_configured),
        }

    permissions.register("/api/auth/setup", RoutePermission.PUBLIC, methods=["POST"])

    @app.post("/api/auth/setup")
    async def auth_setup(request: Request, body: dict[str, Any]) -> dict[str, Any]:
        limiter: LoginRateLimiter = app.state.rate_limiter
        peer_ip = _client_peer_ip(request)
        xff = request.headers.get("x-forwarded-for")
        if not limiter.record_attempt(peer_ip, xff):
            retry = int(limiter.retry_after(peer_ip, xff)) + 1
            raise HTTPException(
                status_code=429,
                detail="Too many authentication attempts",
                headers={"Retry-After": str(retry)},
            )

        setup_token = str(body.get("setup_token") or "")
        password = str(body.get("password") or "")
        username = str(body.get("username") or "admin")

        try:
            pv = setup_manager.complete_setup(setup_token, password, username=username)
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        limiter.reset(peer_ip, xff)
        token = issue_jwt(
            setup_manager.username,
            key=jwt_key,
            password_version=pv,
            role="admin",
        )
        return {
            "status": "configured",
            "username": setup_manager.username,
            "access_token": token,
            "token_type": "bearer",
            "password_version": pv,
        }

    permissions.register("/api/auth/login", RoutePermission.PUBLIC, methods=["POST"])

    @app.post("/api/auth/login")
    async def auth_login(request: Request, body: dict[str, Any]) -> dict[str, Any]:
        limiter: LoginRateLimiter = app.state.rate_limiter
        peer_ip = _client_peer_ip(request)
        xff = request.headers.get("x-forwarded-for")
        if not limiter.record_attempt(peer_ip, xff):
            retry = int(limiter.retry_after(peer_ip, xff)) + 1
            raise HTTPException(
                status_code=429,
                detail="Too many login attempts",
                headers={"Retry-After": str(retry)},
            )

        username = str(body.get("username") or "admin")
        password = str(body.get("password") or "")
        if not setup_manager.authenticate(username, password):
            raise HTTPException(status_code=401, detail="Invalid username or password")

        limiter.reset(peer_ip, xff)
        token = issue_jwt(
            setup_manager.username,
            key=jwt_key,
            password_version=setup_manager.password_version,
            role="admin",
        )
        return {
            "access_token": token,
            "token_type": "bearer",
            "password_version": setup_manager.password_version,
        }

    # ---------------------------------------------------------------
    # Authenticated REST & SSE endpoints
    # ---------------------------------------------------------------

    permissions.register("/api/sessions", RoutePermission.AUTHENTICATED, methods=["GET"])

    @app.get("/api/sessions", dependencies=[Depends(require_read_auth)])
    async def list_sessions() -> list[dict[str, Any]]:
        """List all known sessions."""
        store = _make_session_store()
        sessions = store.list_sessions()
        return [
            {
                "session_id": s.session_id,
                "target": s.target,
                "model": s.model,
                "status": s.status,
                "start_time": str(s.start_time),
                "cost_usd": s.cost_usd,
                "token_count": s.token_count,
            }
            for s in sessions
        ]

    permissions.register(
        "/api/sessions/{session_id}", RoutePermission.AUTHENTICATED, methods=["GET"]
    )

    @app.get("/api/sessions/{session_id}", dependencies=[Depends(require_read_auth)])
    async def get_session(session_id: str) -> dict[str, Any]:
        """Get details for a specific session."""
        store = _make_session_store()
        try:
            session = store.load(session_id)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Session not found") from exc
        if not session:
            raise HTTPException(status_code=404, detail="Session not found")
        return {
            "session_id": session.session_id,
            "target": session.target,
            "model": session.model,
            "status": session.status,
            "start_time": str(session.start_time),
            "cost_usd": session.cost_usd,
            "token_count": session.token_count,
            "open_ports": session.open_ports,
            "services": session.services,
            "vulnerabilities": session.vulnerabilities,
            "exploit_results": session.exploit_results,
            "flags_found": session.flags_found,
        }

    permissions.register(
        "/api/sessions/{session_id}/events", RoutePermission.AUTHENTICATED, methods=["GET"]
    )

    @app.get("/api/sessions/{session_id}/events", dependencies=[Depends(require_authenticated)])
    async def session_events(
        session_id: str,
        last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
        once: bool = False,
    ) -> StreamingResponse:
        """Header-only authenticated SSE event stream with ``Last-Event-ID`` catch-up."""
        cursor = 0
        if last_event_id is not None and last_event_id.strip():
            try:
                cursor = max(0, int(last_event_id.strip()))
            except ValueError as exc:
                raise HTTPException(
                    status_code=400, detail="Invalid Last-Event-ID header"
                ) from exc

        stream = broadcaster.subscribe(session_id, last_event_id=cursor, once=once)
        return StreamingResponse(
            stream,
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    permissions.register(
        "/api/sessions/{session_id}/btw", RoutePermission.AUTHENTICATED, methods=["POST"]
    )

    @app.post("/api/sessions/{session_id}/btw", dependencies=[Depends(require_authenticated)])
    async def session_btw(session_id: str, body: dict[str, Any]) -> dict[str, Any]:
        """Submit an out-of-band ``/btw`` side question without interrupting the main loop."""
        question = str(body.get("question") or "").strip()
        if not question:
            raise HTTPException(status_code=400, detail="question is required")
        try:
            mentions = parse_chat_mentions(question)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        mention_dicts = [{"kind": m.kind, "record_id": m.record_id} for m in mentions]
        event = broadcaster.publish(
            session_id,
            "btw_question",
            {"question": question, "mentions": mention_dicts},
        )
        return {
            "session_id": session_id,
            "event_id": event.event_id,
            "question": question,
            "mentions": mention_dicts,
            "status": "queued",
        }

    permissions.register("/api/metrics", RoutePermission.AUTHENTICATED, methods=["GET"])

    @app.get("/api/metrics", dependencies=[Depends(require_read_auth)])
    async def get_metrics() -> dict[str, Any]:
        """Get current metrics in JSON format."""
        tracker = _make_cost_tracker()
        summary = tracker.get_summary()
        return {
            "input_tokens": summary.input_tokens,
            "output_tokens": summary.output_tokens,
            "total_cost_usd": summary.total_cost_usd,
            "tool_calls": summary.tool_calls,
        }

    permissions.register("/api/metrics/prometheus", RoutePermission.AUTHENTICATED, methods=["GET"])

    @app.get("/api/metrics/prometheus", dependencies=[Depends(require_read_auth)])
    async def get_prometheus_metrics() -> PlainTextResponse:
        """Get metrics in Prometheus exposition format."""
        collector = MetricsCollector()
        return PlainTextResponse(content=collector.format_prometheus())

    permissions.register("/api/traffic/ingest", RoutePermission.AUTHENTICATED, methods=["POST"])

    @app.post("/api/traffic/ingest", dependencies=[Depends(require_authenticated)])
    async def traffic_ingest(body: dict[str, Any]) -> dict[str, Any]:
        """Accept Chrome extension or external HTTP capture batches into TrafficStore."""
        exchanges = body.get("exchanges")
        if not isinstance(exchanges, list):
            raise HTTPException(status_code=400, detail="exchanges must be a list")
        store = _get_traffic_store()
        ingested = ingest_external_exchanges(store, exchanges)
        return {"ingested": ingested}

    permissions.register("/api/assets/search", RoutePermission.AUTHENTICATED, methods=["POST"])

    @app.post("/api/assets/search", dependencies=[Depends(require_authenticated)])
    async def assets_search(body: dict[str, Any]) -> dict[str, Any]:
        """Compile, validate, and execute an Asset DSL query against AssetStore."""
        query = str(body.get("query") or "")
        scope_raw = body.get("scope")
        scope_filter = str(scope_raw) if scope_raw else None
        limit = int(body.get("limit") or 200)

        store = AssetStore(path=asset_store_path)
        try:
            compiled, results = execute_asset_search(
                store, query, scope=scope_filter, limit=limit
            )
        except AssetQueryError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            store.close()

        return {
            "query": query,
            "where_sql": compiled.where_sql,
            "params": list(compiled.params),
            "count": len(results),
            "results": results,
        }

    permissions.register("/api/mentions/validate", RoutePermission.AUTHENTICATED, methods=["POST"])

    @app.post("/api/mentions/validate", dependencies=[Depends(require_authenticated)])
    async def mentions_validate(body: dict[str, Any]) -> dict[str, Any]:
        """Parse and validate structured ``@[kind#id]`` mentions from chat text."""
        text = str(body.get("text") or "")
        max_mentions = int(body.get("max_mentions") or 10)
        try:
            mentions = parse_chat_mentions(text, max_mentions=max_mentions)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "mentions": [{"kind": m.kind, "record_id": m.record_id} for m in mentions],
            "count": len(mentions),
        }

    # ---------------------------------------------------------------
    # Disclosure & ASM REST endpoints
    # ---------------------------------------------------------------

    permissions.register("/api/disclosure/queue", RoutePermission.AUTHENTICATED, methods=["GET"])

    @app.get("/api/disclosure/queue", dependencies=[Depends(require_read_auth)])
    async def disclosure_queue(
        state: str | None = None, repo: str | None = None
    ) -> list[dict[str, Any]]:
        from clearwing.sourcehunt.disclosure_db import DisclosureDB

        db = DisclosureDB()
        try:
            return list(db.get_queue(state=state, repo_url=repo))
        finally:
            db.close()

    permissions.register(
        "/api/disclosure/{finding_id}/validate", RoutePermission.ADMIN, methods=["POST"]
    )

    @app.post("/api/disclosure/{finding_id}/validate", dependencies=[Depends(require_admin)])
    async def disclosure_validate(finding_id: str, body: dict[str, Any]) -> dict[str, Any]:
        from clearwing.sourcehunt.disclosure_db import DisclosureDB
        from clearwing.sourcehunt.disclosure_workflow import DisclosureWorkflow

        db = DisclosureDB()
        try:
            wf = DisclosureWorkflow(db)
            reviewer = str(body.get("reviewer", "web"))
            notes = str(body.get("notes", ""))
            wf.validate(finding_id, reviewer, notes)
            return {"status": "validated", "finding_id": finding_id}
        finally:
            db.close()

    permissions.register(
        "/api/disclosure/{finding_id}/reject", RoutePermission.ADMIN, methods=["POST"]
    )

    @app.post("/api/disclosure/{finding_id}/reject", dependencies=[Depends(require_admin)])
    async def disclosure_reject(finding_id: str, body: dict[str, Any]) -> dict[str, Any]:
        from clearwing.sourcehunt.disclosure_db import DisclosureDB
        from clearwing.sourcehunt.disclosure_workflow import DisclosureWorkflow

        db = DisclosureDB()
        try:
            wf = DisclosureWorkflow(db)
            reviewer = str(body.get("reviewer", "web"))
            reason = str(body.get("reason", ""))
            wf.reject(finding_id, reviewer, reason)
            return {"status": "rejected", "finding_id": finding_id}
        finally:
            db.close()

    permissions.register(
        "/api/disclosure/{finding_id}/send", RoutePermission.ADMIN, methods=["POST"]
    )

    @app.post("/api/disclosure/{finding_id}/send", dependencies=[Depends(require_admin)])
    async def disclosure_send(finding_id: str, body: dict[str, Any]) -> dict[str, Any]:
        from clearwing.sourcehunt.disclosure_db import DisclosureDB
        from clearwing.sourcehunt.disclosure_workflow import DisclosureWorkflow

        db = DisclosureDB()
        try:
            wf = DisclosureWorkflow(db)
            templates = wf.send_disclosure(
                finding_id,
                reviewer=str(body.get("reviewer", "web")),
                reporter_name=str(body.get("reporter_name", "(your name)")),
                reporter_affiliation=str(body.get("reporter_affiliation", "(your affiliation)")),
                reporter_email=str(body.get("reporter_email", "(your email)")),
            )
            return {
                "status": "sent",
                "finding_id": finding_id,
                "templates": list(templates.keys()),
            }
        finally:
            db.close()

    permissions.register("/api/disclosure/status", RoutePermission.AUTHENTICATED, methods=["GET"])

    @app.get("/api/disclosure/status", dependencies=[Depends(require_read_auth)])
    async def disclosure_status() -> dict[str, Any]:
        from clearwing.sourcehunt.disclosure_db import DisclosureDB
        from clearwing.sourcehunt.disclosure_workflow import DisclosureWorkflow

        db = DisclosureDB()
        try:
            wf = DisclosureWorkflow(db)
            return dict(wf.get_dashboard())
        finally:
            db.close()

    permissions.register("/api/asm/scopes", RoutePermission.AUTHENTICATED, methods=["GET"])

    @app.get("/api/asm/scopes", dependencies=[Depends(require_read_auth)])
    async def asm_scopes() -> list[dict[str, Any]]:
        """List ASM scopes with an asset count each."""
        store = AssetStore(path=asset_store_path)
        try:
            return [
                {
                    "scope": name,
                    "assets": sum(store.stats(name).values()),
                    "types": store.stats(name),
                }
                for name in store.scopes()
            ]
        finally:
            store.close()

    permissions.register(
        "/api/asm/scopes/{scope}/assets", RoutePermission.AUTHENTICATED, methods=["GET"]
    )

    @app.get("/api/asm/scopes/{scope}/assets", dependencies=[Depends(require_read_auth)])
    async def asm_assets(scope: str, asset_type: str | None = None) -> list[dict[str, Any]]:
        """List the assets in a scope (optionally filtered by type)."""
        store = AssetStore(path=asset_store_path)
        try:
            return [a.to_dict() for a in store.known_assets(scope, asset_type)]
        finally:
            store.close()

    # ---------------------------------------------------------------
    # Operator & WebSocket endpoints (ADMIN, unlocked dynamically on setup)
    # ---------------------------------------------------------------

    permissions.register(
        "/api/sessions/{session_id}/message", RoutePermission.AUTHENTICATED, methods=["POST"]
    )
    permissions.register(
        "/api/sessions/{session_id}/approve", RoutePermission.ADMIN, methods=["POST"]
    )
    permissions.register("/api/operate", RoutePermission.ADMIN, methods=["POST"])
    permissions.register("/api/operate/{session_id}", RoutePermission.ADMIN, methods=["GET"])
    permissions.register(
        "/api/operate/{session_id}/pause", RoutePermission.ADMIN, methods=["POST"]
    )
    permissions.register(
        "/api/operate/{session_id}/resume", RoutePermission.ADMIN, methods=["POST"]
    )
    permissions.register(
        "/api/operate/{session_id}/cancel", RoutePermission.ADMIN, methods=["POST"]
    )
    permissions.register("/ws/agent", RoutePermission.ADMIN)

    _operator_tasks: dict[str, asyncio.Task[Any]] = {}
    _pending_approvals: dict[str, asyncio.Queue[dict[str, Any]]] = {}

    if not _api_key and not setup_manager.is_configured:
        logger.error(
            "CLEARWING_WEB_API_KEY is not set; /api/operate* and /ws/agent will "
            "return 503 until CLEARWING_WEB_API_KEY is set or /api/auth/setup completes."
        )

    @app.post(
        "/api/sessions/{session_id}/message",
        dependencies=[Depends(require_authenticated)],
    )
    async def session_message(session_id: str, body: dict[str, Any]) -> dict[str, Any]:
        """Submit a user or steering message into a session and publish to SSE."""
        text = str(body.get("content") or body.get("text") or "").strip()
        if not text:
            raise HTTPException(status_code=400, detail="content is required")
        try:
            mentions = parse_chat_mentions(text)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        mention_dicts = [{"kind": m.kind, "record_id": m.record_id} for m in mentions]
        event = broadcaster.publish(
            session_id,
            "user_message",
            {"content": text, "mentions": mention_dicts},
        )
        return {
            "session_id": session_id,
            "event_id": event.event_id,
            "mentions": mention_dicts,
            "status": "accepted",
        }

    @app.post(
        "/api/sessions/{session_id}/approve",
        dependencies=[Depends(require_operator_ready), Depends(require_admin)],
    )
    async def session_approve(session_id: str, body: dict[str, Any]) -> dict[str, Any]:
        """Resolve a pending approval (allow / deny / redirect) for a session."""
        action = str(body.get("action") or ("allow" if body.get("approved") else "deny")).lower()
        if action not in ("allow", "deny", "redirect"):
            raise HTTPException(status_code=400, detail="action must be allow, deny, or redirect")
        decision = {
            "action": action,
            "approved": action in ("allow", "redirect"),
            "reason": str(body.get("reason") or ""),
            "redirect_args": body.get("redirect_args"),
        }
        queue = _pending_approvals.setdefault(session_id, asyncio.Queue())
        queue.put_nowait(decision)
        event = broadcaster.publish(session_id, "approval_resolved", decision)
        return {"session_id": session_id, "event_id": event.event_id, **decision}

    @app.post(
        "/api/operate",
        dependencies=[Depends(require_operator_ready), Depends(require_admin)],
    )
    async def start_operator(request_body: dict[str, Any]) -> dict[str, Any]:
        """Start an autonomous Operator agent session."""
        target = request_body.get("target")
        goals = request_body.get("goals", [])
        if not target or not goals:
            raise HTTPException(status_code=400, detail="target and goals are required")

        resolved_model = request_body.get("model")
        if not resolved_model:
            try:
                from clearwing.core import Config
                from clearwing.providers import resolve_llm_endpoint

                resolved_model = resolve_llm_endpoint(
                    config_provider=Config().get_provider_section()
                ).model
            except Exception:
                resolved_model = "claude-sonnet-4-6"

        session_id = uuid.uuid4().hex[:8]
        _sessions[session_id] = {
            "status": "running",
            "target": target,
            "goals": goals,
            "paused": False,
            "result": None,
        }
        broadcaster.publish(session_id, "session_started", {"target": target, "goals": goals})

        async def run_operator() -> None:
            bus = EventBus()
            sse_handlers: dict[EventType, Any] = {}
            bridge_map = {
                EventType.TOOL_START: "tool_start",
                EventType.TOOL_RESULT: "tool_result",
                EventType.FLAG_FOUND: "flag_found",
                EventType.COST_UPDATE: "cost_update",
                EventType.FINDING_RECORDED: "finding_recorded",
                EventType.APPROVAL_NEEDED: "approval_needed",
                EventType.ASSET_DISCOVERED: "asset_discovered",
            }
            for et, kind in bridge_map.items():

                def _make_bridge(event_kind: str) -> Any:
                    def _bridge(data: Any) -> None:
                        try:
                            payload = (
                                data
                                if isinstance(data, dict)
                                else asdict(data)
                                if hasattr(data, "__dataclass_fields__")
                                else {"value": str(data)}
                            )
                            broadcaster.publish(session_id, event_kind, payload)
                        except Exception:
                            logger.debug("SSE bridge failed for %s", event_kind, exc_info=True)

                    return _bridge

                h = _make_bridge(kind)
                sse_handlers[et] = h
                bus.subscribe(et, h)

            try:

                def on_message(role: str, content: str) -> None:
                    broadcaster.publish(
                        session_id, "operator_message", {"role": role, "content": content}
                    )

                config = OperatorConfig(
                    goals=goals,
                    target=target,
                    model=resolved_model,
                    base_url=request_body.get("base_url"),
                    api_key=request_body.get("api_key"),
                    max_turns=request_body.get("max_turns", 50),
                    timeout_minutes=request_body.get("timeout_minutes", 30),
                    auto_approve_exploits=False,
                    lhost=request_body.get("lhost", "host.docker.internal"),
                    lport=request_body.get("lport", 9999),
                    on_message=on_message,
                )
                operator = OperatorAgent(config)
                result = await operator.arun()
                _sessions[session_id]["status"] = result.status
                _sessions[session_id]["result"] = {
                    "status": result.status,
                    "turns": result.turns,
                    "findings": result.findings,
                    "flags_found": result.flags_found,
                    "cost_usd": result.cost_usd,
                    "tokens_used": result.tokens_used,
                    "duration_seconds": result.duration_seconds,
                    "escalation_question": result.escalation_question,
                    "error": result.error,
                }
                broadcaster.publish(
                    session_id, "session_completed", {"status": result.status}
                )
            except asyncio.CancelledError:
                _sessions[session_id]["status"] = "cancelled"
                broadcaster.publish(session_id, "session_cancelled", {"status": "cancelled"})
            except Exception as exc:
                _sessions[session_id]["status"] = "error"
                _sessions[session_id]["result"] = {"error": str(exc)}
                broadcaster.publish(session_id, "error", {"message": str(exc)})
            finally:
                for et, h in sse_handlers.items():
                    bus.unsubscribe(et, h)
                _operator_tasks.pop(session_id, None)

        _operator_tasks[session_id] = asyncio.create_task(run_operator())

        return {"session_id": session_id, "status": "running"}

    @app.get(
        "/api/operate/{session_id}",
        dependencies=[Depends(require_operator_ready), Depends(require_admin)],
    )
    async def get_operator_status(session_id: str) -> dict[str, Any]:
        """Get the status of an operator session."""
        if session_id not in _sessions:
            raise HTTPException(status_code=404, detail="Session not found")
        return _sessions[session_id]

    @app.post(
        "/api/operate/{session_id}/pause",
        dependencies=[Depends(require_operator_ready), Depends(require_admin)],
    )
    async def pause_operator(session_id: str) -> dict[str, Any]:
        if session_id not in _sessions:
            raise HTTPException(status_code=404, detail="Session not found")
        _sessions[session_id]["paused"] = True
        _sessions[session_id]["status"] = "paused"
        broadcaster.publish(session_id, "session_paused", {"paused": True})
        return {"session_id": session_id, "status": "paused"}

    @app.post(
        "/api/operate/{session_id}/resume",
        dependencies=[Depends(require_operator_ready), Depends(require_admin)],
    )
    async def resume_operator(session_id: str) -> dict[str, Any]:
        if session_id not in _sessions:
            raise HTTPException(status_code=404, detail="Session not found")
        _sessions[session_id]["paused"] = False
        _sessions[session_id]["status"] = "running"
        broadcaster.publish(session_id, "session_resumed", {"paused": False})
        return {"session_id": session_id, "status": "running"}

    @app.post(
        "/api/operate/{session_id}/cancel",
        dependencies=[Depends(require_operator_ready), Depends(require_admin)],
    )
    async def cancel_operator(session_id: str) -> dict[str, Any]:
        if session_id not in _sessions:
            raise HTTPException(status_code=404, detail="Session not found")
        task = _operator_tasks.get(session_id)
        if task is not None and not task.done():
            task.cancel()
        _sessions[session_id]["status"] = "cancelled"
        broadcaster.publish(session_id, "session_cancelled", {"status": "cancelled"})
        return {"session_id": session_id, "status": "cancelled"}

    # ---------------------------------------------------------------
    # WebSocket endpoint for real-time streaming
    # ---------------------------------------------------------------

    @app.websocket("/ws/agent")
    async def agent_websocket(websocket: WebSocket) -> None:
        """WebSocket endpoint for interactive agent sessions."""
        if not _ws_authorized(websocket):
            await websocket.close(code=1008)
            return
        await websocket.accept()

        message_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

        bus: EventBus | None
        handlers: dict[EventType, Any] = {}
        try:
            bus = EventBus()

            def on_event(event_type_name: str) -> Any:
                def handler(data: Any) -> None:
                    try:
                        if isinstance(data, dict | list | str | int | float | bool | type(None)):
                            serializable: Any = data
                        elif hasattr(data, "__dataclass_fields__"):
                            serializable = asdict(data)
                        else:
                            serializable = str(data)
                        message_queue.put_nowait({"type": event_type_name, "data": serializable})
                    except Exception:
                        logger.debug("Failed to enqueue event", exc_info=True)

                return handler

            event_map = {
                EventType.MESSAGE: "agent_message",
                EventType.TOOL_START: "tool_start",
                EventType.TOOL_RESULT: "tool_result",
                EventType.FLAG_FOUND: "flag_found",
                EventType.COST_UPDATE: "cost_update",
                EventType.ERROR: "error",
                EventType.APPROVAL_NEEDED: "approval_needed",
                EventType.CAMPAIGN_PROGRESS: "campaign_progress",
                EventType.SOURCEHUNT_STAGE: "sourcehunt_stage",
                EventType.HUNT_PROGRESS: "hunt_progress",
                EventType.VALIDATION_RESULT: "validation_result",
                EventType.DISCLOSURE_UPDATE: "disclosure_update",
                EventType.BENCHMARK_PROGRESS: "benchmark_progress",
                EventType.EVAL_PROGRESS: "eval_progress",
                EventType.ASSET_DISCOVERED: "asset_discovered",
            }
            for et, name in event_map.items():
                h = on_event(name)
                handlers[et] = h
                bus.subscribe(et, h)
        except ImportError:
            bus = None
            handlers = {}

        graph: Any = None
        config: dict[str, Any] | None = None

        try:
            while True:
                try:
                    while not message_queue.empty():
                        msg = message_queue.get_nowait()
                        await websocket.send_json(msg)
                except asyncio.QueueEmpty:
                    pass

                try:
                    raw = await asyncio.wait_for(websocket.receive_text(), timeout=0.1)
                    data = json.loads(raw)
                except asyncio.TimeoutError:
                    continue
                except (WebSocketDisconnect, json.JSONDecodeError):
                    break

                msg_type = data.get("type")

                if msg_type == "start":
                    model = data.get("model", "claude-sonnet-4-6")
                    target = data.get("target", "")
                    session_id = uuid.uuid4().hex[:8]

                    graph = create_agent(
                        model_name=model,
                        session_id=session_id,
                        base_url=data.get("base_url"),
                        api_key=data.get("api_key"),
                    )
                    config = {"configurable": {"thread_id": f"ws-{session_id}"}}

                    await websocket.send_json(
                        {
                            "type": "started",
                            "session_id": session_id,
                            "target": target,
                            "model": model,
                        }
                    )

                elif msg_type == "message" and graph and config:
                    content = data.get("content", "")
                    input_msg = {"messages": [{"role": "user", "content": content}]}

                    try:
                        last_content = ""
                        async for event in graph.astream(input_msg, config, stream_mode="values"):
                            msgs = event.get("messages", [])
                            if msgs:
                                last = msgs[-1]
                                if hasattr(last, "content") and last.type == "ai":
                                    c = last.content
                                    if isinstance(c, list):
                                        c = "\n".join(
                                            p["text"]
                                            for p in c
                                            if isinstance(p, dict) and p.get("type") == "text"
                                        )
                                    if c:
                                        last_content = str(c)
                        if last_content:
                            await websocket.send_json(
                                {
                                    "type": "agent_message",
                                    "data": {"content": last_content},
                                }
                            )
                    except Exception as exc:
                        await websocket.send_json(
                            {
                                "type": "error",
                                "data": {"message": str(exc)},
                            }
                        )

                elif msg_type == "approve" and graph and config:
                    approved = data.get("approved", False)
                    try:
                        await graph.ainvoke(Command(resume=approved), config)
                    except Exception as exc:
                        await websocket.send_json(
                            {
                                "type": "error",
                                "data": {"message": str(exc)},
                            }
                        )

        except WebSocketDisconnect:
            pass
        finally:
            if bus and handlers:
                for et, h in handlers.items():
                    bus.unsubscribe(et, h)

    permissions.assert_all_routes_registered(app)
    return app
