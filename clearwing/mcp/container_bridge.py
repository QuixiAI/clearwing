"""Containerized stdio MCP bridge backed by admin-only profiles."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Protocol

import yaml  # type: ignore[import-untyped]
from pydantic import BaseModel, ConfigDict, Field, field_validator

from clearwing.sandbox.validate import ExecValidationError, validate_env

MAX_MCP_PROFILES: int = 16
MAX_MCP_RESPONSE_BYTES: int = 900 * 1024

_PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


class MCPProfileError(ValueError):
    """Raised when an MCP container profile or profile file is invalid."""


class MCPBridgeError(RuntimeError):
    """Raised when a containerized MCP call fails."""


class MCPContainerResponseTooLargeError(MCPBridgeError):
    """Raised when a containerized MCP server exceeds ``MAX_MCP_RESPONSE_BYTES``."""


class MCPContainerProfile(BaseModel):
    """Validated admin-only profile for running a stdio MCP server in a container."""

    model_config = ConfigDict(extra="forbid")

    name: str
    image: str
    command: str
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    memory_mib: int = Field(default=512, ge=32, le=16384)
    cpus: float = Field(default=1.0, gt=0.0, le=16.0)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        if not _PROFILE_NAME_RE.match(value):
            raise ValueError(
                f"Invalid MCP profile name {value!r}: must match {_PROFILE_NAME_RE.pattern}"
            )
        return value

    @field_validator("image")
    @classmethod
    def _validate_image(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or any(ch in cleaned for ch in ("\x00", "\r", "\n", " ")):
            raise ValueError(f"Invalid container image reference: {value!r}")
        return cleaned

    @field_validator("command")
    @classmethod
    def _validate_command(cls, value: str) -> str:
        if not value or not value.startswith("/"):
            raise ValueError(f"MCP profile command must be an absolute path: {value!r}")
        if "\x00" in value:
            raise ValueError("NUL byte not allowed in command")
        return value

    @field_validator("args")
    @classmethod
    def _validate_args(cls, value: list[str]) -> list[str]:
        for idx, arg in enumerate(value):
            if "\x00" in arg:
                raise ValueError(f"NUL byte not allowed in args[{idx}]")
        return value

    @field_validator("env")
    @classmethod
    def _validate_env(cls, value: dict[str, str]) -> dict[str, str]:
        try:
            validate_env(value)
        except ExecValidationError as exc:
            raise ValueError(str(exc)) from exc
        return value

    def config_fingerprint(self) -> str:
        """Return a deterministic SHA-256 hex digest of this profile for drift detection."""
        canonical = json.dumps(
            {
                "name": self.name,
                "image": self.image,
                "command": self.command,
                "args": self.args,
                "env": dict(sorted(self.env.items())),
                "memory_mib": self.memory_mib,
                "cpus": self.cpus,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()


def _is_within_root(candidate: Path, root: Path) -> bool:
    try:
        candidate.relative_to(root)
    except ValueError:
        return False
    return True


def _check_not_in_forbidden_roots(path: Path, forbidden_roots: Sequence[Path]) -> None:
    resolved_path = path.resolve()
    absolute_path = path.absolute()
    for root in forbidden_roots:
        resolved_root = root.resolve()
        absolute_root = root.absolute()
        if _is_within_root(resolved_path, resolved_root) or _is_within_root(
            absolute_path, absolute_root
        ):
            raise MCPProfileError(
                f"MCP profile path {path!s} is inside forbidden workspace root {root!s}"
            )


def _extract_raw_entries(raw_data: Any) -> list[dict[str, Any]]:
    if isinstance(raw_data, dict) and "profiles" in raw_data:
        raw_data = raw_data["profiles"]

    if isinstance(raw_data, list):
        entries: list[dict[str, Any]] = []
        for idx, item in enumerate(raw_data):
            if not isinstance(item, dict):
                raise MCPProfileError(f"Profile entry at index {idx} must be a mapping")
            entries.append(dict(item))
        return entries

    if isinstance(raw_data, dict):
        entries = []
        for name, item in raw_data.items():
            if not isinstance(item, dict):
                raise MCPProfileError(f"Profile {name!r} must be a mapping")
            entry = dict(item)
            entry.setdefault("name", str(name))
            entries.append(entry)
        return entries

    raise MCPProfileError("MCP profiles file must contain a mapping or list of profiles")


def load_mcp_profiles(
    path: Path,
    *,
    forbidden_roots: Sequence[Path] = (),
) -> dict[str, MCPContainerProfile]:
    """Load admin-only MCP container profiles from JSON or YAML.

    Refuses profile files located inside any directory in ``forbidden_roots``,
    caps the profile count at ``MAX_MCP_PROFILES`` (16), and validates every
    profile with ``MCPContainerProfile``.
    """
    profile_path = Path(path)
    _check_not_in_forbidden_roots(profile_path, forbidden_roots)

    if not profile_path.is_file():
        raise MCPProfileError(f"MCP profiles file does not exist: {profile_path}")

    raw_text = profile_path.read_text(encoding="utf-8")
    if profile_path.suffix.lower() == ".json":
        raw_data = json.loads(raw_text)
    else:
        raw_data = yaml.safe_load(raw_text)

    if raw_data is None:
        return {}

    entries = _extract_raw_entries(raw_data)
    if len(entries) > MAX_MCP_PROFILES:
        raise MCPProfileError(
            f"Too many MCP profiles: {len(entries)} exceeds maximum of {MAX_MCP_PROFILES}"
        )

    profiles: dict[str, MCPContainerProfile] = {}
    for entry in entries:
        profile = MCPContainerProfile.model_validate(entry)
        if profile.name in profiles:
            raise MCPProfileError(f"Duplicate MCP profile name: {profile.name!r}")
        profiles[profile.name] = profile

    return profiles


def build_mcp_container_spec(
    task_id: str,
    profile: MCPContainerProfile,
    *,
    workspace_mount: str = "/workspace",
) -> dict[str, Any]:
    """Build a hardened Docker container configuration for a stdio MCP profile."""
    if not _TASK_ID_RE.match(task_id):
        raise ValueError(f"Invalid task_id {task_id!r}: must match {_TASK_ID_RE.pattern}")
    if not workspace_mount.startswith("/") or "\x00" in workspace_mount:
        raise ValueError(f"workspace_mount must be an absolute POSIX path: {workspace_mount!r}")

    mem_limit = f"{profile.memory_mib}m"
    return {
        "image": profile.image,
        "command": [profile.command, *profile.args],
        "environment": dict(profile.env),
        "user": "10001:10001",
        "read_only": True,
        "init": True,
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "pids_limit": 256,
        "mem_limit": mem_limit,
        "memswap_limit": mem_limit,
        "nano_cpus": int(profile.cpus * 1_000_000_000),
        "tmpfs": {"/tmp": "rw,noexec,nosuid,size=128m"},
        "network": f"clearwing-task-{task_id}",
        "working_dir": workspace_mount,
        "stdin_open": True,
        "tty": False,
        "labels": {
            "clearwing.managed": "true",
            "clearwing.task_id": task_id,
            "clearwing.mcp.server": profile.name,
            "clearwing.mcp.fingerprint": profile.config_fingerprint(),
        },
    }


class ContainerSession(Protocol):
    """Protocol for an attached stdio MCP container session."""

    @property
    def fingerprint(self) -> str:
        """Profile fingerprint of the running container."""
        ...

    async def send_and_receive(self, payload: bytes, *, timeout: float) -> bytes:
        """Send one JSON-RPC line and return one response line."""
        ...

    async def close(self) -> None:
        """Terminate and remove the container session."""
        ...


SessionFactory = Callable[[str, MCPContainerProfile, dict[str, Any]], Awaitable[ContainerSession]]


class MCPContainerBridge:
    """Manages per-(task_id, server_name) containerized stdio MCP sessions.

    Serializes calls per ``(task_id, server_name)`` with an ``asyncio.Lock``,
    enforces ``MAX_MCP_RESPONSE_BYTES``, detects profile drift via
    ``config_fingerprint()``, and resets only the affected server container on
    timeout, oversized response, or transport crash.
    """

    def __init__(
        self,
        profiles: Mapping[str, MCPContainerProfile],
        *,
        session_factory: SessionFactory | None = None,
        request_timeout: float = 30.0,
        max_response_bytes: int = MAX_MCP_RESPONSE_BYTES,
        workspace_mount: str = "/workspace",
    ) -> None:
        self._profiles: dict[str, MCPContainerProfile] = dict(profiles)
        self._session_factory = session_factory
        self._request_timeout = request_timeout
        self._max_response_bytes = max_response_bytes
        self._workspace_mount = workspace_mount
        self._locks: dict[tuple[str, str], asyncio.Lock] = {}
        self._sessions: dict[tuple[str, str], ContainerSession] = {}
        self._req_ids: dict[tuple[str, str], int] = {}

    def _get_lock(self, key: tuple[str, str]) -> asyncio.Lock:
        lock = self._locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[key] = lock
        return lock

    def _next_id(self, key: tuple[str, str]) -> int:
        next_val = self._req_ids.get(key, 0) + 1
        self._req_ids[key] = next_val
        return next_val

    def has_session(self, task_id: str, server_name: str) -> bool:
        """Return ``True`` if an active container session exists for ``(task_id, server_name)``."""
        return (task_id, server_name) in self._sessions

    async def _close_session_unlocked(self, key: tuple[str, str]) -> None:
        session = self._sessions.pop(key, None)
        if session is not None:
            try:
                await session.close()
            except Exception:
                pass

    async def _ensure_session_unlocked(
        self,
        task_id: str,
        profile: MCPContainerProfile,
    ) -> ContainerSession:
        key = (task_id, profile.name)
        existing = self._sessions.get(key)
        expected_fp = profile.config_fingerprint()
        if existing is not None:
            if existing.fingerprint == expected_fp:
                return existing
            await self._close_session_unlocked(key)

        if self._session_factory is None:
            raise MCPBridgeError("No container session factory configured for MCPContainerBridge")

        spec = build_mcp_container_spec(
            task_id,
            profile,
            workspace_mount=self._workspace_mount,
        )
        session = await self._session_factory(task_id, profile, spec)
        self._sessions[key] = session
        return session

    async def call(
        self,
        task_id: str,
        server_name: str,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """Execute a serialized JSON-RPC call against a task's MCP server container."""
        profile = self._profiles.get(server_name)
        if profile is None:
            raise KeyError(f"Unknown MCP container profile: {server_name!r}")

        key = (task_id, server_name)
        eff_timeout = self._request_timeout if timeout is None else timeout
        lock = self._get_lock(key)

        async with lock:
            session = await self._ensure_session_unlocked(task_id, profile)
            req_id = self._next_id(key)
            request_bytes = (
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": method,
                        "params": params or {},
                    },
                    separators=(",", ":"),
                )
                + "\n"
            ).encode("utf-8")

            try:
                raw_response = await asyncio.wait_for(
                    session.send_and_receive(request_bytes, timeout=eff_timeout),
                    timeout=eff_timeout,
                )
            except (asyncio.TimeoutError, TimeoutError) as exc:
                await self._close_session_unlocked(key)
                raise TimeoutError(
                    f"MCP server {server_name!r} for task {task_id!r} timed out "
                    f"after {eff_timeout:.1f}s"
                ) from exc
            except Exception as exc:
                await self._close_session_unlocked(key)
                raise MCPBridgeError(
                    f"MCP server {server_name!r} for task {task_id!r} crashed: {exc}"
                ) from exc

            if len(raw_response) > self._max_response_bytes:
                await self._close_session_unlocked(key)
                raise MCPContainerResponseTooLargeError(
                    f"MCP response from {server_name!r} exceeded "
                    f"{self._max_response_bytes} bytes (got {len(raw_response)})"
                )

            try:
                parsed = json.loads(raw_response.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                await self._close_session_unlocked(key)
                raise MCPBridgeError(
                    f"Invalid JSON-RPC response from {server_name!r}: {exc}"
                ) from exc

            if not isinstance(parsed, dict):
                await self._close_session_unlocked(key)
                raise MCPBridgeError(f"Non-object JSON-RPC response from {server_name!r}")

            if "error" in parsed:
                raise MCPBridgeError(f"MCP error from {server_name!r}: {parsed['error']}")

            result = parsed.get("result", {})
            if isinstance(result, dict):
                return result
            return {"value": result}

    async def reset_server(self, task_id: str, server_name: str) -> None:
        """Reset only the specified ``(task_id, server_name)`` container session."""
        key = (task_id, server_name)
        lock = self._get_lock(key)
        async with lock:
            await self._close_session_unlocked(key)

    async def close_task(self, task_id: str) -> None:
        """Close all container sessions belonging to ``task_id``."""
        matching_keys = [key for key in list(self._sessions) if key[0] == task_id]
        for key in matching_keys:
            lock = self._get_lock(key)
            async with lock:
                await self._close_session_unlocked(key)


__all__ = [
    "ContainerSession",
    "MAX_MCP_PROFILES",
    "MAX_MCP_RESPONSE_BYTES",
    "MCPBridgeError",
    "MCPContainerBridge",
    "MCPContainerProfile",
    "MCPContainerResponseTooLargeError",
    "MCPProfileError",
    "SessionFactory",
    "build_mcp_container_spec",
    "load_mcp_profiles",
]
