"""Label-scoped force-kill of sandbox containers (Recursive SourceHunt §10.2).

The recursive watchdog abandons a unit that exceeds its hard timeout; this
helper additionally force-removes the *labelled* sandbox containers that unit
left behind, reclaiming their resources instead of waiting for the process-wide
registry safety net. Killing is scoped to a **label selector** (never all
`managed-by=clearwing` containers), so a run only reaps its own sandboxes and
never another concurrent run's / tenant's.

Pure stdlib + subprocess-injected, so it is unit-testable without a Docker
daemon. Best-effort: any docker error is swallowed and reported in the result;
the watchdog's abandon+retry does not depend on the kill succeeding.
"""

from __future__ import annotations

import subprocess
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from types import ModuleType


def format_label(key: str, value: str) -> str:
    """`key=value` as docker's `--filter label=` expects."""
    return f"{key}={value}"


@dataclass
class KillResult:
    selector: str
    container_ids: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


def kill_by_label(
    label_selector: str,
    *,
    process: ModuleType = subprocess,
    env: dict[str, str] | None = None,
    timeout: int = 30,
) -> KillResult:
    """Force-remove every container carrying ``label_selector`` (``key=value``).

    1. ``docker ps -aq --filter label=<selector>`` → ids
    2. ``docker rm -f <ids>``

    ``env`` routes the docker CLI at the right daemon (e.g. the DinD socket via
    ``DOCKER_HOST``). Never raises: errors are collected on the result.
    """
    result = KillResult(selector=label_selector)
    if not label_selector or "=" not in label_selector:
        result.errors.append(f"invalid label selector: {label_selector!r}")
        return result

    try:
        listed = process.run(
            ["docker", "ps", "-aq", "--filter", f"label={label_selector}"],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
    except Exception as e:  # noqa: BLE001 - best-effort
        result.errors.append(f"list failed: {e}")
        return result
    if listed.returncode != 0:
        result.errors.append((listed.stderr or "docker ps failed").strip())
        return result

    ids = [line.strip() for line in (listed.stdout or "").splitlines() if line.strip()]
    result.container_ids = ids
    if not ids:
        return result  # nothing to kill — a clean no-op

    try:
        removed = process.run(
            ["docker", "rm", "-f", *ids],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
    except Exception as e:  # noqa: BLE001
        result.errors.append(f"rm failed: {e}")
        return result
    if removed.returncode != 0:
        result.errors.append((removed.stderr or "docker rm -f failed").strip())
        return result

    result.removed = [line.strip() for line in (removed.stdout or "").splitlines() if line.strip()]
    return result


def _build_proc_scan_script(uid: int) -> str:
    """Build a POSIX ``/bin/sh`` script that SIGKILLs non-PID-1 processes of ``uid``."""
    return (
        f"TARGET_UID={uid}; "
        "self=$$; "
        "_matches_uid() { "
        '[ -r "$1/status" ] || return 1; '
        "while IFS='\t ' read -r k v _rest; do "
        'if [ "$k" = "Uid:" ]; then '
        '[ "$v" = "$TARGET_UID" ] && return 0; '
        "return 1; "
        "fi; "
        'done < "$1/status"; '
        "return 1; "
        "}; "
        "for d in /proc/[0-9]*; do "
        '[ -d "$d" ] || continue; '
        'pid="${d#/proc/}"; '
        '[ "$pid" = "1" ] && continue; '
        '[ "$pid" = "$self" ] && continue; '
        'if _matches_uid "$d"; then kill -9 "$pid" 2>/dev/null || true; fi; '
        "done; "
        "remaining=0; "
        "for d in /proc/[0-9]*; do "
        '[ -d "$d" ] || continue; '
        'pid="${d#/proc/}"; '
        '[ "$pid" = "1" ] && continue; '
        '[ "$pid" = "$self" ] && continue; '
        'if _matches_uid "$d"; then remaining=$((remaining + 1)); fi; '
        "done; "
        'printf "REMAINING=%d\\n" "$remaining"; '
        '[ "$remaining" -eq 0 ]'
    )


def kill_uid_via_proc_scan(
    exec_fn: Callable[[list[str]], tuple[int, str]],
    uid: int = 10001,
) -> bool:
    """Kill all non-PID-1 processes owned by ``uid`` via a POSIX ``/proc`` scan.

    Intended to execute inside the container as the worker UID so ``cap_drop: ALL``
    is preserved (no ``CAP_KILL`` or root required). Returns ``True`` only when
    the scan exits 0 and confirms zero non-PID-1 processes remain for ``uid``.
    Any error, non-zero exit, invalid UID, or surviving process returns ``False``
    so the caller fails closed by force-removing the container.
    """
    if isinstance(uid, bool) or uid <= 0:
        return False

    argv = ["/bin/sh", "-c", _build_proc_scan_script(uid)]
    try:
        exit_code, output = exec_fn(argv)
    except Exception:  # noqa: BLE001 - fail closed on any exec error
        return False

    if exit_code != 0:
        return False

    stripped = (output or "").strip()
    if not stripped or stripped == "0":
        return True
    lines = [line.strip() for line in stripped.splitlines() if line.strip()]
    return lines[-1] == "REMAINING=0"


@dataclass
class _PendingTeardown:
    container_id: str
    reason: str = ""
    last_error: str = ""


class ContainerTeardownTracker:
    """Track and force-remove exact captured container IDs on failure or timeout.

    Removes only the exact ``container_id`` captured at the time of timeout,
    cancellation, or unproven exec completion using ``docker rm -f <captured_id>``,
    never by container name or broad label, so a replacement container can never
    be killed accidentally. Failed removals are retained in memory and retried
    via :meth:`retry_pending`.
    """

    def __init__(
        self,
        *,
        process: ModuleType = subprocess,
        env: dict[str, str] | None = None,
        timeout: int = 30,
    ) -> None:
        self._process = process
        self._env = env
        self._timeout = timeout
        self._lock = threading.Lock()
        self._pending: dict[str, _PendingTeardown] = {}

    @property
    def pending_ids(self) -> list[str]:
        """Return currently pending container IDs in insertion order."""
        with self._lock:
            return list(self._pending.keys())

    def pending_details(self) -> dict[str, str]:
        """Return ``{container_id: last_error or reason}`` for pending removals."""
        with self._lock:
            return {
                cid: entry.last_error or entry.reason for cid, entry in self._pending.items()
            }

    def record(self, container_id: str, *, reason: str = "") -> None:
        """Record a captured container ID as needing teardown."""
        cid = container_id.strip()
        if not cid:
            return
        with self._lock:
            if cid not in self._pending:
                self._pending[cid] = _PendingTeardown(container_id=cid, reason=reason)
            elif reason and not self._pending[cid].reason:
                self._pending[cid].reason = reason

    def teardown(self, container_id: str, *, reason: str = "") -> bool:
        """Force-remove ``container_id`` via ``docker rm -f <container_id>``.

        Returns ``True`` if the container was removed (or no longer exists).
        On failure, retains ``container_id`` in the pending queue for later
        :meth:`retry_pending` calls and returns ``False``.
        """
        cid = container_id.strip()
        if not cid:
            return False

        removed, err = self._rm_container(cid)
        with self._lock:
            if removed:
                self._pending.pop(cid, None)
                return True
            entry = self._pending.get(cid)
            if entry is None:
                self._pending[cid] = _PendingTeardown(
                    container_id=cid,
                    reason=reason,
                    last_error=err,
                )
            else:
                if reason and not entry.reason:
                    entry.reason = reason
                entry.last_error = err
            return False

    def retry_pending(self) -> dict[str, bool]:
        """Retry ``docker rm -f`` for every pending container ID.

        Returns a mapping of ``{container_id: removed_ok}`` for each attempted ID.
        Successfully removed IDs are cleared; failures remain queued.
        """
        with self._lock:
            snapshot = list(self._pending.keys())

        outcomes: dict[str, bool] = {}
        for cid in snapshot:
            outcomes[cid] = self.teardown(cid)
        return outcomes

    def _rm_container(self, container_id: str) -> tuple[bool, str]:
        try:
            proc = self._process.run(
                ["docker", "rm", "-f", container_id],
                capture_output=True,
                text=True,
                timeout=self._timeout,
                env=self._env,
            )
        except Exception as exc:  # noqa: BLE001 - retain for retry
            return False, f"docker rm -f failed: {exc}"

        if proc.returncode == 0:
            return True, ""

        stderr = (proc.stderr or "").strip()
        if "no such container" in stderr.lower():
            return True, ""
        return False, stderr or f"docker rm -f exited with status {proc.returncode}"

