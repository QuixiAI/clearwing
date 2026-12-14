"""Tamper-proof persistent tmux execution, smart watchdogs, and scanner output hygiene."""

from __future__ import annotations

import hashlib
import re
import shlex
import time
import uuid
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field

POLL_INTERVAL_SECONDS: float = 0.5
POLL_BACKOFF_FACTOR: float = 1.5
POLL_MAX_INTERVAL_SECONDS: float = 2.0
STALL_SECONDS: float = 3.0
HUNG_PROCESS_SECONDS: float = 30.0
AUTO_BACKGROUND_SECONDS: float = 60.0
SIZE_WATCHDOG_CHARS: int = 5_000_000
MAX_CONSECUTIVE_CAPTURE_FAILURES: int = 5

_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ESC2_RE = re.compile(r"\x1b[@-Z\\-_]")
_C0_RE = re.compile(r"[\x00-\x08\x0b-\x0c\x0e-\x1f\x7f]")

_INTERACTIVE_PROMPT_RE = re.compile(
    r"(?:"
    r"msf6\s*>\s*$"
    r"|meterpreter\s*>\s*$"
    r"|sliver\s*>\s*$"
    r"|\(Pdb\)\s*$"
    r"|>>>\s*$"
    r"|mysql>\s*$"
    r"|ftp>\s*$"
    r"|Password:\s*$"
    r"|\[y/N\]\s*$"
    r"|\[Y/n\]\s*$"
    r"|[$#>?:]\s*$"
    r")",
    re.IGNORECASE,
)


def strip_terminal_noise(text: str) -> str:
    """Strip OSC, CSI, 2-char ESC sequences, and C0 control bytes (preserving \\t/\\n/\\r)."""
    cleaned = _OSC_RE.sub("", text)
    cleaned = _CSI_RE.sub("", cleaned)
    cleaned = _ESC2_RE.sub("", cleaned)
    cleaned = _C0_RE.sub("", cleaned)
    return cleaned.replace("\r\n", "\n").replace("\r", "\n")


def compress_repetitive_lines(text: str, *, keep_edges: int = 5, prefix_len: int = 24) -> str:
    """Fold long runs of identical-prefix scanner lines (e.g. nmap/nuclei) keeping edges."""
    lines = text.splitlines()
    if len(lines) <= keep_edges * 2 + 2:
        return text

    out: list[str] = []
    i = 0
    n = len(lines)
    while i < n:
        key = lines[i][:prefix_len].strip()
        j = i + 1
        if key:
            while j < n and lines[j][:prefix_len].strip() == key:
                j += 1
        run_len = j - i
        if run_len > keep_edges * 2 + 1:
            out.extend(lines[i : i + keep_edges])
            omitted = run_len - (keep_edges * 2)
            out.append(f"[... {omitted} similar lines omitted ({key!r}) ...]")
            out.extend(lines[j - keep_edges : j])
        else:
            out.extend(lines[i:j])
        i = j
    return "\n".join(out)


def is_interactive_prompt(screen_text: str) -> bool:
    """Return True if the last non-blank line looks like an interactive REPL/shell prompt."""
    for line in reversed(strip_terminal_noise(screen_text).splitlines()):
        stripped = line.strip()
        if stripped:
            return bool(_INTERACTIVE_PROMPT_RE.search(stripped))
    return False


def build_wrapped_command(command: str, generation: str | None = None) -> tuple[str, str]:
    """Wrap a shell command with a unique 32-hex generation UUID for tamper-proof completion."""
    gen = generation or uuid.uuid4().hex
    wrapped = f"__cw_generation={gen}; builtin eval -- {shlex.quote(command)}"
    return gen, wrapped


def build_prompt_command_hook(socket_name: str) -> str:
    """Return the PROMPT_COMMAND hook that writes pane-scoped ``@cw_completion``."""
    safe_sock = shlex.quote(socket_name)
    return (
        '__cw_status=$?; '
        f'tmux -L {safe_sock} set-option -p -t "$TMUX_PANE" '
        '@cw_completion "$__cw_generation:$$:$__cw_status:$PWD" 2>/dev/null || true'
    )


def parse_completion_option(
    raw_option: str,
    *,
    expected_generation: str,
    expected_pane_pid: int,
) -> tuple[bool, int, str]:
    """Verify pane-scoped ``@cw_completion`` against expected generation UUID and shell PID.

    Returns ``(completed, exit_code, cwd)``.
    """
    parts = raw_option.strip().split(":", 3)
    if len(parts) != 4:
        return False, 0, ""
    gen, pid_str, status_str, cwd = parts
    if gen != expected_generation:
        return False, 0, ""
    try:
        pid = int(pid_str)
        exit_code = int(status_str)
    except ValueError:
        return False, 0, ""
    if pid != expected_pane_pid:
        return False, 0, ""
    return True, exit_code, cwd


@dataclass
class BackgroundJob:
    """Tracks a command detached into background execution."""

    job_id: str
    session: str
    command: str
    generation: str
    started_at: float = field(default_factory=time.monotonic)
    completed: bool = False
    exit_code: int | None = None
    output_diff: str = ""
    notified: bool = False


@dataclass(frozen=True)
class TmuxExecResult:
    """Result of a persistent tmux command execution."""

    output: str
    exit_code: int | None
    cwd: str = ""
    backgrounded: bool = False
    job_id: str | None = None
    awaiting_input: bool = False
    hung: bool = False
    aborted_by_size_watchdog: bool = False


class StalePollTracker:
    """Detects 3 consecutive identical passive reads and injects a [STALE] pivot hint."""

    def __init__(self, *, max_entries: int = 128, threshold: int = 3) -> None:
        self._max_entries = max_entries
        self._threshold = max(2, threshold)
        self._history: OrderedDict[str, list[str]] = OrderedDict()

    def record_read(self, session_key: str, content: str) -> bool:
        """Record a passive read; returns True when stale threshold is reached."""
        digest = hashlib.sha256(strip_terminal_noise(content).encode("utf-8")).hexdigest()
        hist = self._history.get(session_key, [])
        hist.append(digest)
        if len(hist) > self._threshold:
            hist = hist[-self._threshold :]
        self._history[session_key] = hist
        self._history.move_to_end(session_key)
        while len(self._history) > self._max_entries:
            self._history.popitem(last=False)
        return len(hist) == self._threshold and len(set(hist)) == 1

    def reset(self, session_key: str) -> None:
        self._history.pop(session_key, None)


class TmuxWatchdogLoop:
    """Adaptive polling controller for persistent tmux command execution."""

    def __init__(
        self,
        *,
        poll_interval: float = POLL_INTERVAL_SECONDS,
        max_poll_interval: float = POLL_MAX_INTERVAL_SECONDS,
        stall_seconds: float = STALL_SECONDS,
        hung_seconds: float = HUNG_PROCESS_SECONDS,
        auto_background_seconds: float = AUTO_BACKGROUND_SECONDS,
        size_watchdog_chars: int = SIZE_WATCHDOG_CHARS,
    ) -> None:
        self.poll_interval = poll_interval
        self.max_poll_interval = max_poll_interval
        self.stall_seconds = stall_seconds
        self.hung_seconds = hung_seconds
        self.auto_background_seconds = auto_background_seconds
        self.size_watchdog_chars = size_watchdog_chars
        self.jobs: dict[str, BackgroundJob] = {}
        self.stale_tracker = StalePollTracker()

    def next_poll_interval(self, current: float, *, changed: bool) -> float:
        """Geometric backoff while silent; snap back to base interval on any output."""
        if changed:
            return self.poll_interval
        return min(self.max_poll_interval, current * POLL_BACKOFF_FACTOR)

    def register_background_job(self, session: str, command: str, generation: str) -> BackgroundJob:
        job_id = uuid.uuid4().hex[:10]
        job = BackgroundJob(
            job_id=job_id,
            session=session,
            command=command,
            generation=generation,
        )
        self.jobs[job_id] = job
        return job

    def drain_completed_notifications(self) -> list[str]:
        """Return push-based <system-reminder> strings for completed background jobs."""
        reminders: list[str] = []
        for job in self.jobs.values():
            if job.completed and not job.notified:
                job.notified = True
                cleaned = compress_repetitive_lines(strip_terminal_noise(job.output_diff))
                if len(cleaned) > 15_000:
                    cleaned = cleaned[:7500] + "\n[... truncated ...]\n" + cleaned[-7500:]
                reminders.append(
                    f"[background job {job.job_id} ({job.session}) finished: exit={job.exit_code}]\n"
                    f"Command: {job.command}\n{cleaned}"
                )
        return reminders

    def wait_for_command(
        self,
        *,
        session: str,
        command: str,
        generation: str,
        expected_pane_pid: int,
        baseline_screen: str,
        capture_fn: Callable[[], str],
        completion_fn: Callable[[], str],
        interrupt_fn: Callable[[], None],
        is_input: bool = False,
        sleep_fn: Callable[[float], None] = time.sleep,
        clock_fn: Callable[[], float] = time.monotonic,
    ) -> TmuxExecResult:
        """Drive adaptive polling with completion verification, stall/hung detection, and watchdogs."""
        start = clock_fn()
        last_change = start
        last_screen = baseline_screen
        interval = self.poll_interval
        capture_failures = 0

        while True:
            raw_opt = completion_fn()
            done, exit_code, cwd = parse_completion_option(
                raw_opt,
                expected_generation=generation,
                expected_pane_pid=expected_pane_pid,
            )
            try:
                screen = capture_fn()
                capture_failures = 0
            except Exception:
                capture_failures += 1
                if capture_failures >= MAX_CONSECUTIVE_CAPTURE_FAILURES:
                    return TmuxExecResult(
                        output="[tmux capture circuit breaker tripped]",
                        exit_code=-1,
                        hung=True,
                    )
                sleep_fn(interval)
                continue

            if len(screen) >= self.size_watchdog_chars:
                interrupt_fn()
                cleaned = compress_repetitive_lines(strip_terminal_noise(screen[-15_000:]))
                return TmuxExecResult(
                    output=(
                        f"{cleaned}\n[SIZE WATCHDOG: output exceeded {self.size_watchdog_chars} "
                        "chars; sent Ctrl-C. Redirect noisy output to a file.]"
                    ),
                    exit_code=130,
                    aborted_by_size_watchdog=True,
                )

            if done:
                cleaned = compress_repetitive_lines(strip_terminal_noise(screen))
                return TmuxExecResult(output=cleaned, exit_code=exit_code, cwd=cwd)

            now = clock_fn()
            changed = screen != last_screen
            if changed:
                last_screen = screen
                last_change = now

            if not is_input and (now - start) >= self.auto_background_seconds:
                job = self.register_background_job(session, command, generation)
                cleaned = compress_repetitive_lines(strip_terminal_noise(screen))
                return TmuxExecResult(
                    output=(
                        f"{cleaned}\n[AUTO-BACKGROUNDED as job {job.job_id} after "
                        f"{self.auto_background_seconds:.0f}s]"
                    ),
                    exit_code=None,
                    backgrounded=True,
                    job_id=job.job_id,
                )

            idle_for = now - last_change
            if screen != baseline_screen and idle_for >= self.stall_seconds:
                if is_interactive_prompt(screen):
                    return TmuxExecResult(
                        output=strip_terminal_noise(screen),
                        exit_code=None,
                        awaiting_input=True,
                    )
                if idle_for >= self.hung_seconds:
                    return TmuxExecResult(
                        output=(
                            f"{compress_repetitive_lines(strip_terminal_noise(screen))}\n"
                            f"[HUNG PROCESS: no output for {self.hung_seconds:.0f}s]"
                        ),
                        exit_code=None,
                        hung=True,
                    )

            interval = self.next_poll_interval(interval, changed=changed)
            sleep_fn(interval)
