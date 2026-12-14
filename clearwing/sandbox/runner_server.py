"""Bearer-authenticated sandbox runner HTTP server isolating Docker socket access."""

from __future__ import annotations

import asyncio
import hmac
import os
from collections.abc import Awaitable, Callable, Mapping
from enum import Enum
from pathlib import Path
from typing import Any

from aiohttp import web
from aiohttp.typedefs import Handler

from clearwing.sandbox.validate import (
    ExecValidationError,
    validate_exec_request,
    validate_workdir,
)

ExecHandler = Callable[
    [list[str], dict[str, str], str, list[str], float | None],
    Awaitable[dict[str, Any]],
]
KillHandler = Callable[[str], Awaitable[dict[str, Any]]]


class SandboxMode(str, Enum):
    """Execution mode controlling whether sandbox isolation is mandatory."""

    REQUIRED = "required"
    BEST_EFFORT = "best_effort"


def get_sandbox_mode(environ: Mapping[str, str] | None = None) -> SandboxMode:
    """Return the configured ``SandboxMode`` from ``CLEARWING_SANDBOX_MODE``."""
    source: Mapping[str, str] = os.environ if environ is None else environ
    raw = source.get("CLEARWING_SANDBOX_MODE", "").strip().lower()
    if not raw or raw in {"best_effort", "best-effort"}:
        return SandboxMode.BEST_EFFORT
    if raw == "required":
        return SandboxMode.REQUIRED
    raise ValueError(
        f"Invalid CLEARWING_SANDBOX_MODE {raw!r}; expected 'required' or 'best_effort'"
    )


class RunnerAuthMiddleware:
    """Constant-time ``Authorization: Bearer <token>`` middleware for every runner route."""

    __middleware_version__ = 1

    def __init__(self, token: str) -> None:
        if not isinstance(token, str) or not token.strip():
            raise ValueError("Runner bearer token must be a non-empty string")
        self._token = token

    async def __call__(
        self,
        request: web.Request,
        handler: Handler,
    ) -> web.StreamResponse:
        auth_header = request.headers.get("Authorization", "")
        prefix = "Bearer "
        if not auth_header.startswith(prefix):
            return web.json_response(
                {"error": "missing_or_invalid_authorization"},
                status=401,
            )
        supplied = auth_header[len(prefix) :]
        if not hmac.compare_digest(supplied, self._token):
            return web.json_response(
                {"error": "invalid_bearer_token"},
                status=401,
            )
        return await handler(request)


class SandboxRunnerServer:
    """Lightweight aiohttp runner server isolating container execution behind bearer auth."""

    def __init__(
        self,
        token: str,
        *,
        exec_handler: ExecHandler | None = None,
        kill_handler: KillHandler | None = None,
        profile_handlers: dict[str, tuple[Callable[[], Awaitable[None]], Callable[[], Awaitable[None]]]] | None = None,
        allowed_root: str = "/workspace",
    ) -> None:
        self._auth = RunnerAuthMiddleware(token)
        self._exec_handler = exec_handler
        self._kill_handler = kill_handler
        self._profile_handlers = dict(profile_handlers or {})
        self._profile_states: dict[str, str] = {k: "stopped" for k in self._profile_handlers}
        self._profile_tasks: dict[str, asyncio.Task[Any]] = {}
        self._allowed_root = allowed_root
        self._runner: web.AppRunner | None = None
        self._site: web.BaseSite | None = None
        self._unix_path: Path | None = None
        self.address: tuple[str, int] | None = None

    def build_app(self) -> web.Application:
        """Create the ``aiohttp.web.Application`` with bearer auth on all routes."""
        app = web.Application(middlewares=[self._auth])
        app.router.add_get("/v1/health", self._handle_health)
        app.router.add_post("/v1/exec", self._handle_exec)
        app.router.add_post("/v1/kill", self._handle_kill)
        app.router.add_get("/v1/profiles", self._handle_list_profiles)
        app.router.add_post("/v1/profiles/{workload}/start", self._handle_start_profile)
        app.router.add_post("/v1/profiles/{workload}/stop", self._handle_stop_profile)
        return app

    async def _handle_health(self, request: web.Request) -> web.Response:
        del request
        return web.json_response(
            {
                "status": "ok",
                "sandbox_mode": get_sandbox_mode().value,
            }
        )

    async def _handle_list_profiles(self, request: web.Request) -> web.Response:
        del request
        return web.json_response({"profiles": dict(self._profile_states)})

    async def _handle_start_profile(self, request: web.Request) -> web.Response:
        workload = request.match_info["workload"]
        if workload not in self._profile_handlers:
            return web.json_response({"error": f"unknown profile: {workload}"}, status=404)
        if self._profile_states.get(workload) in ("starting", "running"):
            return web.json_response(
                {"workload": workload, "state": self._profile_states[workload]}, status=202
            )
        start_fn, _ = self._profile_handlers[workload]
        self._profile_states[workload] = "starting"

        async def _spawn() -> None:
            try:
                await start_fn()
                self._profile_states[workload] = "running"
            except Exception:
                self._profile_states[workload] = "error"

        self._profile_tasks[workload] = asyncio.create_task(_spawn())
        return web.json_response({"workload": workload, "state": "starting"}, status=202)

    async def _handle_stop_profile(self, request: web.Request) -> web.Response:
        workload = request.match_info["workload"]
        if workload not in self._profile_handlers:
            return web.json_response({"error": f"unknown profile: {workload}"}, status=404)
        _, stop_fn = self._profile_handlers[workload]
        task = self._profile_tasks.pop(workload, None)
        if task is not None and not task.done():
            task.cancel()
        await stop_fn()
        self._profile_states[workload] = "stopped"
        return web.json_response({"workload": workload, "state": "stopped"}, status=200)

    async def _handle_exec(self, request: web.Request) -> web.Response:
        try:
            payload = await request.json()
        except Exception:
            return web.json_response({"error": "invalid_json"}, status=400)

        if not isinstance(payload, dict):
            return web.json_response({"error": "payload_must_be_object"}, status=400)

        raw_argv = payload.get("argv")
        raw_env = payload.get("env", {})
        raw_workdir = payload.get("workdir", self._allowed_root)
        raw_scope = payload.get("scope_entries", [])
        raw_timeout = payload.get("timeout")

        if not isinstance(raw_argv, list):
            return web.json_response({"error": "argv_must_be_list"}, status=400)
        if not isinstance(raw_env, dict):
            return web.json_response({"error": "env_must_be_object"}, status=400)
        if not isinstance(raw_workdir, str):
            return web.json_response({"error": "workdir_must_be_string"}, status=400)
        if not isinstance(raw_scope, list):
            return web.json_response({"error": "scope_entries_must_be_list"}, status=400)
        if raw_timeout is not None and not isinstance(raw_timeout, (int, float)):
            return web.json_response({"error": "timeout_must_be_number"}, status=400)

        try:
            validate_exec_request(
                raw_argv,
                env=raw_env,
                workdir=raw_workdir,
                scope_entries=raw_scope,
                allowed_root=self._allowed_root,
            )
            normalized_workdir = validate_workdir(raw_workdir, allowed_root=self._allowed_root)
        except ExecValidationError as exc:
            return web.json_response({"error": str(exc)}, status=400)

        if self._exec_handler is None:
            return web.json_response({"error": "exec_handler_not_configured"}, status=501)

        timeout_val = float(raw_timeout) if raw_timeout is not None else None
        result = await self._exec_handler(
            list(raw_argv),
            dict(raw_env),
            normalized_workdir,
            list(raw_scope),
            timeout_val,
        )
        return web.json_response(result)

    async def _handle_kill(self, request: web.Request) -> web.Response:
        try:
            payload = await request.json()
        except Exception:
            return web.json_response({"error": "invalid_json"}, status=400)

        if not isinstance(payload, dict):
            return web.json_response({"error": "payload_must_be_object"}, status=400)

        task_id = payload.get("task_id")
        if not isinstance(task_id, str) or not task_id.strip():
            return web.json_response({"error": "task_id_must_be_non_empty_string"}, status=400)

        if self._kill_handler is not None:
            result = await self._kill_handler(task_id)
            return web.json_response(result)
        return web.json_response({"killed": True, "task_id": task_id})

    async def start_tcp(self, host: str = "127.0.0.1", port: int = 0) -> tuple[str, int]:
        """Start the runner server on an internal TCP address and return ``(host, port)``."""
        app = self.build_app()
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, host=host, port=port)
        await site.start()
        self._runner = runner
        self._site = site

        server = site._server
        sockets = getattr(server, "sockets", None) if server is not None else None
        if not sockets:
            raise RuntimeError("Failed to bind runner TCP socket")
        sockname = sockets[0].getsockname()
        self.address = (str(sockname[0]), int(sockname[1]))
        return self.address

    async def start_unix(self, socket_path: Path | str, *, mode: int = 0o600) -> Path:
        """Start the runner server on a Unix domain socket with restricted permissions."""
        path = Path(socket_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            path.unlink()

        app = self.build_app()
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.UnixSite(runner, str(path))
        await site.start()
        os.chmod(path, mode)
        self._runner = runner
        self._site = site
        self._unix_path = path
        return path

    async def stop(self) -> None:
        """Shut down the runner server and remove any Unix socket file."""
        if self._runner is not None:
            await self._runner.cleanup()
        self._runner = None
        self._site = None
        self.address = None
        if self._unix_path is not None:
            if self._unix_path.exists():
                self._unix_path.unlink()
            self._unix_path = None


__all__ = [
    "ExecHandler",
    "KillHandler",
    "RunnerAuthMiddleware",
    "SandboxMode",
    "SandboxRunnerServer",
    "get_sandbox_mode",
]
