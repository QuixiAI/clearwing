"""Benchmark provenance capture and cancel-then-verify-terminal teardown hygiene."""

from __future__ import annotations

import asyncio
import hashlib
import json
import platform
import subprocess
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any


class ProvenanceCaptureError(RuntimeError):
    """Raised when mandatory benchmark provenance cannot be captured fail-closed."""


@dataclass(frozen=True)
class BenchmarkProvenance:
    captured_at: float
    git_commit: str
    python_version: str
    model_chain: tuple[str, ...]
    config_sha256: str
    extra: dict[str, Any] = field(default_factory=dict)


def capture_provenance(
    *,
    model_chain: list[str],
    config_payload: dict[str, Any],
    extra: dict[str, Any] | None = None,
) -> BenchmarkProvenance:
    """Capture mandatory provenance; fails closed if model_chain is empty."""
    if not model_chain:
        raise ProvenanceCaptureError("Benchmark provenance requires a non-empty resolved model_chain")
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"], capture_output=True, text=True, timeout=3, check=False
        )
        git_sha = proc.stdout.strip() if proc.returncode == 0 else "unknown"
    except Exception:
        git_sha = "unknown"

    cfg_hash = hashlib.sha256(
        json.dumps(config_payload, sort_keys=True, separators=(",", ":"), default=str).encode()
    ).hexdigest()
    return BenchmarkProvenance(
        captured_at=time.time(),
        git_commit=git_sha,
        python_version=platform.python_version(),
        model_chain=tuple(model_chain),
        config_sha256=cfg_hash,
        extra=dict(extra or {}),
    )


async def cancel_and_verify_terminal(
    *,
    cancel_fn: Callable[[], Awaitable[None]],
    is_terminal_fn: Callable[[], Awaitable[bool]],
    escalate_fn: Callable[[], Awaitable[None]] | None = None,
    timeout_seconds: float = 5.0,
    poll_interval: float = 0.1,
) -> bool:
    """Cancel an active benchmark run and wait for terminal state before target teardown.

    Prevents stale ``connection refused`` errors from polluting postmortem evidence.
    """
    await cancel_fn()
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        if await is_terminal_fn():
            return True
        await asyncio.sleep(poll_interval)
    if escalate_fn is not None:
        await escalate_fn()
        return await is_terminal_fn()
    return False
