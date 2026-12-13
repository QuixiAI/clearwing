"""Startup isolation self-test verifying protected paths cannot be accessed by executors."""

from __future__ import annotations

import os
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class IsolationProbeResult:
    """Outcome of a startup isolation self-test."""

    passed: bool
    degraded: bool
    checks: dict[str, bool] = field(default_factory=dict)
    details: list[str] = field(default_factory=list)


def _default_executor_probe(path: Path) -> bool:
    """Return ``True`` if ``path`` exists and is readable or writable by the current process."""
    if not path.exists():
        return False
    return os.access(path, os.R_OK) or os.access(path, os.W_OK)


def _default_fail_closed() -> bool:
    """Fail closed on root Linux hosts; degrade gracefully on macOS or non-root dev hosts."""
    if sys.platform == "darwin":
        return False
    geteuid = getattr(os, "geteuid", None)
    if callable(geteuid) and geteuid() != 0:
        return False
    return True


def run_isolation_self_test(
    *,
    protected_paths: Sequence[Path],
    executor_probe: Callable[[Path], bool] | None = None,
    fail_closed: bool | None = None,
) -> IsolationProbeResult:
    """Verify that protected key/config paths are neither readable nor writable by the executor.

    ``executor_probe(path)`` must return ``True`` when the executor CAN read or write
    ``path`` (isolation failure) and ``False`` when access is denied (isolated).

    When ``fail_closed`` is ``True`` (or defaults to ``True`` on root Linux), any
    accessible protected path raises ``RuntimeError`` unless
    ``CLEARWING_ALLOW_UNISOLATED=1`` is set in the environment. Otherwise, failures
    return ``IsolationProbeResult(passed=False, degraded=True, ...)``.
    """
    probe = executor_probe if executor_probe is not None else _default_executor_probe
    effective_fail_closed = _default_fail_closed() if fail_closed is None else fail_closed
    allow_unisolated = os.environ.get("CLEARWING_ALLOW_UNISOLATED", "").strip() == "1"

    checks: dict[str, bool] = {}
    details: list[str] = []
    exposed_paths: list[str] = []

    for raw_path in protected_paths:
        path = Path(raw_path)
        key = str(path)
        accessible = bool(probe(path))
        isolated = not accessible
        checks[key] = isolated
        if accessible:
            exposed_paths.append(key)
            details.append(f"EXPOSED: executor can access protected path {key}")
        else:
            details.append(f"ISOLATED: executor cannot access protected path {key}")

    passed = len(exposed_paths) == 0
    if passed:
        return IsolationProbeResult(
            passed=True,
            degraded=False,
            checks=checks,
            details=details,
        )

    if effective_fail_closed and not allow_unisolated:
        joined = ", ".join(exposed_paths)
        raise RuntimeError(
            f"Isolation self-test failed: executor can access protected path(s): {joined}. "
            "Set CLEARWING_ALLOW_UNISOLATED=1 to override in non-production environments."
        )

    return IsolationProbeResult(
        passed=False,
        degraded=True,
        checks=checks,
        details=details,
    )


__all__ = [
    "IsolationProbeResult",
    "run_isolation_self_test",
]
