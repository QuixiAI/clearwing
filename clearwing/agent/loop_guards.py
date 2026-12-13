from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from typing import Any

from clearwing.safety.guardrails.envelope import DataEnvelope

DEFAULT_READONLY_POLL_TOOLS: frozenset[str] = frozenset(
    {
        "kali_execute",
        "proxy_request",
        "browser_navigate",
        "web_fetch",
        "http_request",
    }
)

_SLEEP_CMD_RE = re.compile(r"(?:^|[;&|()\s])sleep(?:\s+\d|\b)", re.IGNORECASE)
_SHELL_ARG_KEYS: frozenset[str] = frozenset({"command", "cmd", "script", "code", "bash"})


class FailLoopDetectedError(RuntimeError):
    """Raised when identical failing tool calls repeat at or above threshold."""

    def __init__(self, tool_name: str, repeat_count: int, signature: str) -> None:
        self.tool_name = tool_name
        self.repeat_count = repeat_count
        self.signature = signature
        super().__init__(
            f"Fail loop detected for tool '{tool_name}' "
            f"({repeat_count} repeated failures, signature={signature})"
        )


class PollLoopDetectedError(RuntimeError):
    """Raised when a read-only tool polls identical output across sleeps."""

    def __init__(self, tool_name: str, repeat_count: int, output_hash: str) -> None:
        self.tool_name = tool_name
        self.repeat_count = repeat_count
        self.output_hash = output_hash
        super().__init__(
            f"Poll loop detected for tool '{tool_name}' "
            f"({repeat_count} identical outputs across sleeps, output_hash={output_hash})"
        )


def _canonical_args(args: dict[str, Any]) -> str:
    return json.dumps(args, sort_keys=True, separators=(",", ":"), default=str)


def _hash_output(output: str) -> str:
    stripped = DataEnvelope.strip_envelopes(output)
    return hashlib.sha256(stripped.encode("utf-8")).hexdigest()


def _is_sleep_call(tool_name: str, args: dict[str, Any]) -> bool:
    lower_name = tool_name.lower()
    if lower_name == "sleep" or lower_name.endswith("_sleep"):
        return True
    for key, value in args.items():
        if isinstance(value, str) and (
            key.lower() in _SHELL_ARG_KEYS or lower_name in {"bash", "shell", "terminal"}
        ):
            if _SLEEP_CMD_RE.search(value):
                return True
    return False


class FailLoopDetector:
    """Detect repeated identical tool failures without resetting on interleaved tools."""

    def __init__(self, threshold: int = 3) -> None:
        if threshold < 1:
            raise ValueError("threshold must be >= 1")
        self.threshold = threshold
        self._counts: dict[tuple[str, str, str], int] = {}

    def record(
        self,
        tool_name: str,
        args: dict[str, Any],
        output: str,
        *,
        is_error: bool,
        is_wrapup_refusal: bool = False,
    ) -> None:
        """Record a tool execution and raise ``FailLoopDetectedError`` on loop."""
        if is_wrapup_refusal:
            return

        canon_args = _canonical_args(args)

        if not is_error:
            to_delete = [
                key
                for key in self._counts
                if key[0] == tool_name and key[1] == canon_args
            ]
            for key in to_delete:
                del self._counts[key]
            return

        output_hash = _hash_output(output)
        key = (tool_name, canon_args, output_hash)
        count = self._counts.get(key, 0) + 1
        self._counts[key] = count

        if count >= self.threshold:
            args_hash = hashlib.sha256(canon_args.encode("utf-8")).hexdigest()[:16]
            signature = f"{tool_name}:{args_hash}:{output_hash[:16]}"
            raise FailLoopDetectedError(
                tool_name=tool_name,
                repeat_count=count,
                signature=signature,
            )


class PollLoopDetector:
    """Detect read-only polling loops returning identical output across sleep calls."""

    def __init__(
        self,
        threshold: int = 3,
        readonly_tools: Iterable[str] | None = None,
    ) -> None:
        if threshold < 1:
            raise ValueError("threshold must be >= 1")
        self.threshold = threshold
        if readonly_tools is None:
            self._readonly_tools = DEFAULT_READONLY_POLL_TOOLS
        else:
            self._readonly_tools = DEFAULT_READONLY_POLL_TOOLS | frozenset(readonly_tools)
        self._last_hash: dict[str, str] = {}
        self._repeat_counts: dict[str, int] = {}
        self._saw_sleep: dict[str, bool] = {}

    def record(self, tool_name: str, args: dict[str, Any], output: str) -> None:
        """Record a tool execution and raise ``PollLoopDetectedError`` on poll loop."""
        if _is_sleep_call(tool_name, args):
            for tracked_tool in self._last_hash:
                self._saw_sleep[tracked_tool] = True
            return

        if tool_name not in self._readonly_tools:
            return

        output_hash = _hash_output(output)
        prev_hash = self._last_hash.get(tool_name)

        if prev_hash != output_hash:
            self._last_hash[tool_name] = output_hash
            self._repeat_counts[tool_name] = 1
            self._saw_sleep[tool_name] = False
            return

        if not self._saw_sleep.get(tool_name, False):
            return

        count = self._repeat_counts.get(tool_name, 1) + 1
        self._repeat_counts[tool_name] = count
        self._saw_sleep[tool_name] = False

        if count >= self.threshold:
            raise PollLoopDetectedError(
                tool_name=tool_name,
                repeat_count=count,
                output_hash=output_hash,
            )
