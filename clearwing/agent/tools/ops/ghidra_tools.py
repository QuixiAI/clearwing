"""Agent tools for interacting with the opt-in zero-egress Ghidra REST sidecar."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from clearwing.agent.tooling import tool
from clearwing.ghidra.client import GhidraClient, GhidraError, GhidraValidationError

_NOT_CONFIGURED_MSG = (
    "Ghidra REST sidecar is not configured. Set CLEARWING_GHIDRA_URL "
    "(and optionally CLEARWING_GHIDRA_TOKEN) to enable Ghidra analysis tools."
)


def _get_ghidra_client() -> tuple[GhidraClient | None, dict[str, Any] | None]:
    base_url = os.environ.get("CLEARWING_GHIDRA_URL", "").strip()
    if not base_url:
        return None, {"status": "unconfigured", "message": _NOT_CONFIGURED_MSG}

    token = os.environ.get("CLEARWING_GHIDRA_TOKEN") or None
    workspace_env = os.environ.get("CLEARWING_WORKSPACE_ROOT", "").strip()
    workspace_root = Path(workspace_env) if workspace_env else None
    try:
        client = GhidraClient(
            base_url,
            token=token,
            workspace_root=workspace_root,
        )
    except (GhidraValidationError, ValueError) as exc:
        return None, {"status": "error", "message": str(exc)}
    return client, None


@tool
def ghidra_status() -> dict[str, Any]:
    """Check health and readiness of the configured Ghidra REST sidecar."""
    client, err = _get_ghidra_client()
    if err is not None or client is None:
        return err or {"status": "unconfigured", "message": _NOT_CONFIGURED_MSG}
    try:
        return {"status": "ok", "data": client.status()}
    except (GhidraError, GhidraValidationError) as exc:
        return {"status": "error", "message": str(exc)}


@tool
def ghidra_analyze(file_path: str) -> dict[str, Any]:
    """Upload a workspace binary to the Ghidra REST sidecar for headless analysis.

    Args:
        file_path: Path to the binary file inside the workspace.

    Returns:
        Dict containing ``job_id`` (normalizing SHA-256 cache hits transparently).
    """
    client, err = _get_ghidra_client()
    if err is not None or client is None:
        return err or {"status": "unconfigured", "message": _NOT_CONFIGURED_MSG}
    try:
        return {"status": "ok", "data": client.analyze(file_path)}
    except (GhidraError, GhidraValidationError) as exc:
        return {"status": "error", "message": str(exc)}


@tool
def ghidra_job(job_id: str) -> dict[str, Any]:
    """Check status and metadata for a Ghidra analysis job.

    Args:
        job_id: Job identifier returned by ``ghidra_analyze``.
    """
    client, err = _get_ghidra_client()
    if err is not None or client is None:
        return err or {"status": "unconfigured", "message": _NOT_CONFIGURED_MSG}
    try:
        return {"status": "ok", "data": client.job(job_id)}
    except (GhidraError, GhidraValidationError) as exc:
        return {"status": "error", "message": str(exc)}


@tool
def ghidra_functions(job_id: str, limit: int = 100) -> dict[str, Any]:
    """List functions discovered in a Ghidra analysis job.

    Args:
        job_id: Job identifier returned by ``ghidra_analyze``.
        limit: Maximum number of functions to return (default 100).
    """
    client, err = _get_ghidra_client()
    if err is not None or client is None:
        return err or {"status": "unconfigured", "message": _NOT_CONFIGURED_MSG}
    try:
        return {"status": "ok", "functions": client.functions(job_id, limit=limit)}
    except (GhidraError, GhidraValidationError) as exc:
        return {"status": "error", "message": str(exc)}


@tool
def ghidra_decompile(job_id: str, addr: str) -> dict[str, Any]:
    """Decompile a function at ``addr`` in a Ghidra analysis job.

    Args:
        job_id: Job identifier returned by ``ghidra_analyze``.
        addr: Hex function address (e.g., ``0x401000`` or ``401000``).
    """
    client, err = _get_ghidra_client()
    if err is not None or client is None:
        return err or {"status": "unconfigured", "message": _NOT_CONFIGURED_MSG}
    try:
        return {"status": "ok", "data": client.decompile(job_id, addr)}
    except (GhidraError, GhidraValidationError) as exc:
        return {"status": "error", "message": str(exc)}


@tool
def ghidra_strings(job_id: str, limit: int = 200) -> dict[str, Any]:
    """List extracted strings from a Ghidra analysis job.

    Args:
        job_id: Job identifier returned by ``ghidra_analyze``.
        limit: Maximum number of strings to return (default 200).
    """
    client, err = _get_ghidra_client()
    if err is not None or client is None:
        return err or {"status": "unconfigured", "message": _NOT_CONFIGURED_MSG}
    try:
        return {"status": "ok", "strings": client.strings(job_id, limit=limit)}
    except (GhidraError, GhidraValidationError) as exc:
        return {"status": "error", "message": str(exc)}


@tool
def ghidra_attack_surface(job_id: str, limit: int = 30) -> dict[str, Any]:
    """Rank functions in a Ghidra analysis job by deterministic security-relevance score.

    Args:
        job_id: Job identifier returned by ``ghidra_analyze``.
        limit: Maximum number of ranked functions to return (default 30).
    """
    client, err = _get_ghidra_client()
    if err is not None or client is None:
        return err or {"status": "unconfigured", "message": _NOT_CONFIGURED_MSG}
    try:
        return {"status": "ok", "functions": client.attack_surface(job_id, limit=limit)}
    except (GhidraError, GhidraValidationError) as exc:
        return {"status": "error", "message": str(exc)}


def get_ghidra_tools() -> list[Any]:
    """Return all Ghidra REST sidecar tools for the agent."""
    return [
        ghidra_status,
        ghidra_analyze,
        ghidra_job,
        ghidra_functions,
        ghidra_decompile,
        ghidra_strings,
        ghidra_attack_surface,
    ]


__all__ = [
    "get_ghidra_tools",
    "ghidra_analyze",
    "ghidra_attack_surface",
    "ghidra_decompile",
    "ghidra_functions",
    "ghidra_job",
    "ghidra_status",
    "ghidra_strings",
]
