"""Read-only `/btw` side-question service with monotonic context snapshots."""

from __future__ import annotations

import asyncio
import copy
import threading
import time
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any

SideQuestionLlmFn = Callable[[str, list[dict[str, Any]], int], Awaitable[str]]

_SIDE_QUESTION_SYSTEM_SUFFIX = (
    "\n\n[SIDE QUESTION MODE — READ-ONLY]\n"
    "Answer the user's side question using only the provided conversation snapshot and side Q&A "
    "history. Do not invoke tools, mutate state, or alter the main agent's plan."
)


@dataclass(frozen=True)
class ContextSnapshot:
    """Immutable point-in-time snapshot of an agent session's context."""

    run_id: str
    version: int
    system_prompt: str
    messages: tuple[dict[str, Any], ...]
    tool_names: tuple[str, ...]
    captured_at: float


@dataclass(frozen=True)
class SideQAEntry:
    """Single side-question exchange stored outside the main agent transcript."""

    question: str
    answer: str
    created_at: float


@dataclass(frozen=True)
class SideQuestionAnswer:
    """Response returned for a `/btw` side question."""

    request_id: str
    session_id: str
    question: str
    answer: str
    snapshot_run_id: str
    snapshot_version: int
    deduplicated: bool
    created_at: float


def parse_btw_question(text: str) -> str | None:
    """Extract the question body from a `/btw <question>` command, or return None."""
    stripped = text.strip()
    if not stripped.startswith("/btw"):
        return None
    rest = stripped[4:]
    if rest and not rest[0].isspace():
        return None
    question = rest.strip()
    return question if question else None


def _extract_tool_call_ids(message: dict[str, Any]) -> set[str]:
    """Return all tool-call IDs initiated by an assistant message."""
    if message.get("role") != "assistant":
        return set()

    ids: set[str] = set()
    tool_calls = message.get("tool_calls")
    if isinstance(tool_calls, list):
        for tc in tool_calls:
            if isinstance(tc, dict):
                tc_id = tc.get("id")
                if isinstance(tc_id, str) and tc_id:
                    ids.add(tc_id)

    content = message.get("content")
    if isinstance(content, list):
        for block in content:
            if isinstance(block, dict) and block.get("type") == "tool_use":
                block_id = block.get("id")
                if isinstance(block_id, str) and block_id:
                    ids.add(block_id)
    return ids


def _extract_tool_result_ids(message: dict[str, Any]) -> set[str]:
    """Return all tool-result IDs answered by a tool or user message."""
    ids: set[str] = set()
    role = message.get("role")
    if role == "tool":
        tc_id = message.get("tool_call_id")
        if isinstance(tc_id, str) and tc_id:
            ids.add(tc_id)

    content = message.get("content")
    if isinstance(content, list):
        for block in content:
            if isinstance(block, dict) and block.get("type") == "tool_result":
                use_id = block.get("tool_use_id")
                if isinstance(use_id, str) and use_id:
                    ids.add(use_id)
    return ids


def _is_tool_result_message(message: dict[str, Any]) -> bool:
    """Return True if the message solely carries tool result(s)."""
    if message.get("role") == "tool":
        return True
    content = message.get("content")
    if isinstance(content, list) and content:
        return all(
            isinstance(block, dict) and block.get("type") == "tool_result" for block in content
        )
    return False


def _copy_at_safe_boundary(messages: Sequence[dict[str, Any]]) -> tuple[dict[str, Any], ...]:
    """Deep-copy messages and trim any incomplete trailing tool_call/tool_result pair."""
    copied: list[dict[str, Any]] = [copy.deepcopy(msg) for msg in messages]

    while copied:
        # Collect trailing tool-result messages that follow the last non-tool-result message.
        tail_result_ids: set[str] = set()
        idx = len(copied) - 1
        while idx >= 0 and _is_tool_result_message(copied[idx]):
            tail_result_ids.update(_extract_tool_result_ids(copied[idx]))
            idx -= 1

        if idx < 0:
            # Only orphaned tool results exist with no preceding assistant tool call.
            copied.clear()
            break

        call_ids = _extract_tool_call_ids(copied[idx])
        if call_ids:
            if call_ids.issubset(tail_result_ids):
                break
            # Incomplete tool_call/tool_result group: drop the assistant call and partial results.
            del copied[idx:]
            continue

        if tail_result_ids:
            # Trailing tool results with no preceding tool_call message: drop orphaned results.
            del copied[idx + 1 :]
            continue

        break

    return tuple(copied)


class SnapshotStore:
    """Thread-safe store enforcing monotonic `(run_id, version)` context snapshots."""

    def __init__(self, *, clock: Callable[[], float] | None = None) -> None:
        self._clock: Callable[[], float] = clock or time.time
        self._lock = threading.RLock()
        self._snapshots: dict[str, ContextSnapshot] = {}
        self._superseded_runs: dict[str, set[str]] = {}

    def update(
        self,
        session_id: str,
        *,
        run_id: str,
        version: int,
        system_prompt: str,
        messages: Sequence[dict[str, Any]],
        tool_names: Sequence[str] = (),
        captured_at: float | None = None,
    ) -> bool:
        """Record a snapshot if `(run_id, version)` is strictly newer than stored state.

        Returns True when accepted, False when ignored as stale.
        """
        if not session_id or not run_id:
            raise ValueError("session_id and run_id must be non-empty")
        if version < 0:
            raise ValueError("version must be non-negative")

        with self._lock:
            superseded = self._superseded_runs.setdefault(session_id, set())
            if run_id in superseded:
                return False

            existing = self._snapshots.get(session_id)
            if existing is not None:
                if existing.run_id == run_id and version <= existing.version:
                    return False
                if existing.run_id != run_id:
                    superseded.add(existing.run_id)

            safe_messages = _copy_at_safe_boundary(messages)
            snapshot = ContextSnapshot(
                run_id=run_id,
                version=version,
                system_prompt=system_prompt,
                messages=safe_messages,
                tool_names=tuple(tool_names),
                captured_at=self._clock() if captured_at is None else captured_at,
            )
            self._snapshots[session_id] = snapshot
            return True

    def get(self, session_id: str) -> ContextSnapshot | None:
        """Return the latest snapshot for ``session_id``, if any."""
        with self._lock:
            return self._snapshots.get(session_id)

    def delete(self, session_id: str) -> None:
        """Remove stored snapshot state for ``session_id``."""
        with self._lock:
            self._snapshots.pop(session_id, None)
            self._superseded_runs.pop(session_id, None)


class SideQuestionService:
    """Read-only `/btw` side-question service isolated from main agent execution."""

    def __init__(
        self,
        snapshot_store: SnapshotStore,
        llm_fn: SideQuestionLlmFn,
        *,
        max_per_session: int = 1,
        max_global: int = 4,
        max_recent_qa: int = 20,
        max_output_tokens: int = 8192,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if max_per_session < 1:
            raise ValueError("max_per_session must be >= 1")
        if max_global < 1:
            raise ValueError("max_global must be >= 1")
        if max_recent_qa < 1:
            raise ValueError("max_recent_qa must be >= 1")
        if max_output_tokens < 1:
            raise ValueError("max_output_tokens must be >= 1")

        self._snapshot_store = snapshot_store
        self._llm_fn = llm_fn
        self._max_per_session = max_per_session
        self._max_global = max_global
        self._max_recent_qa = max_recent_qa
        self._max_output_tokens = max_output_tokens
        self._clock: Callable[[], float] = clock or time.time

        self._global_sem = asyncio.Semaphore(max_global)
        self._session_sems: dict[str, asyncio.Semaphore] = {}
        self._generations: dict[str, int] = {}
        self._history: dict[str, list[SideQAEntry]] = {}
        self._compressed_summary: dict[str, str] = {}
        self._completed: dict[tuple[str, str], SideQuestionAnswer] = {}
        self._inflight: dict[tuple[str, str], asyncio.Future[SideQuestionAnswer]] = {}

    def _session_semaphore(self, session_id: str) -> asyncio.Semaphore:
        sem = self._session_sems.get(session_id)
        if sem is None:
            sem = asyncio.Semaphore(self._max_per_session)
            self._session_sems[session_id] = sem
        return sem

    def clear_session(self, session_id: str) -> int:
        """Clear side-question history and advance the cleanup-fencing generation."""
        next_gen = self._generations.get(session_id, 0) + 1
        self._generations[session_id] = next_gen
        self._history.pop(session_id, None)
        self._compressed_summary.pop(session_id, None)
        stale_keys = [key for key in self._completed if key[0] == session_id]
        for key in stale_keys:
            self._completed.pop(key, None)
        return next_gen

    def get_history(self, session_id: str) -> tuple[SideQAEntry, ...]:
        """Return recent side-question exchanges for ``session_id``."""
        return tuple(self._history.get(session_id, ()))

    def get_compressed_summary(self, session_id: str) -> str:
        """Return the rolling compressed summary of older side Q&A exchanges."""
        return self._compressed_summary.get(session_id, "")

    def _build_prompt_messages(
        self,
        session_id: str,
        snapshot: ContextSnapshot,
        question: str,
    ) -> tuple[str, list[dict[str, Any]]]:
        system_prompt = snapshot.system_prompt + _SIDE_QUESTION_SYSTEM_SUFFIX
        if snapshot.tool_names:
            tools_text = ", ".join(snapshot.tool_names)
            system_prompt += f"\nAvailable main-agent tools (read-only reference): {tools_text}"

        messages: list[dict[str, Any]] = [copy.deepcopy(msg) for msg in snapshot.messages]

        summary = self._compressed_summary.get(session_id, "")
        if summary:
            messages.append(
                {
                    "role": "system",
                    "content": f"[Compressed earlier /btw side-question history]\n{summary}",
                }
            )

        for entry in self._history.get(session_id, ()):
            messages.append({"role": "user", "content": f"/btw {entry.question}"})
            messages.append({"role": "assistant", "content": entry.answer})

        messages.append({"role": "user", "content": f"/btw {question}"})
        return system_prompt, messages

    def _record_exchange_if_current(
        self,
        session_id: str,
        generation: int,
        entry: SideQAEntry,
        cache_key: tuple[str, str] | None,
        response: SideQuestionAnswer,
    ) -> None:
        if self._generations.get(session_id, 0) != generation:
            return

        history = self._history.setdefault(session_id, [])
        history.append(entry)
        if len(history) > self._max_recent_qa:
            overflow = len(history) - self._max_recent_qa
            dropped = history[:overflow]
            del history[:overflow]
            self._append_compressed_summary(session_id, dropped)

        if cache_key is not None:
            self._completed[cache_key] = response

    def _append_compressed_summary(
        self,
        session_id: str,
        dropped: Sequence[SideQAEntry],
    ) -> None:
        lines: list[str] = []
        existing = self._compressed_summary.get(session_id, "")
        if existing:
            lines.append(existing)
        for item in dropped:
            q_brief = " ".join(item.question.split())[:120]
            a_brief = " ".join(item.answer.split())[:160]
            lines.append(f"- Q: {q_brief} | A: {a_brief}")
        combined = "\n".join(lines)
        if len(combined) > 4000:
            combined = combined[-4000:]
        self._compressed_summary[session_id] = combined

    async def ask(
        self,
        session_id: str,
        question: str,
        *,
        client_request_id: str | None = None,
    ) -> SideQuestionAnswer:
        """Answer a `/btw` side question without mutating main agent state."""
        cleaned = question.strip()
        if cleaned.startswith("/btw"):
            parsed = parse_btw_question(cleaned)
            if parsed is None:
                raise ValueError("Side question cannot be empty")
            cleaned = parsed
        if not cleaned:
            raise ValueError("Side question cannot be empty")

        cache_key: tuple[str, str] | None = (
            (session_id, client_request_id) if client_request_id else None
        )
        if cache_key is not None:
            cached = self._completed.get(cache_key)
            if cached is not None:
                return SideQuestionAnswer(
                    request_id=cached.request_id,
                    session_id=cached.session_id,
                    question=cached.question,
                    answer=cached.answer,
                    snapshot_run_id=cached.snapshot_run_id,
                    snapshot_version=cached.snapshot_version,
                    deduplicated=True,
                    created_at=cached.created_at,
                )
            inflight = self._inflight.get(cache_key)
            if inflight is not None:
                result = await asyncio.shield(inflight)
                return SideQuestionAnswer(
                    request_id=result.request_id,
                    session_id=result.session_id,
                    question=result.question,
                    answer=result.answer,
                    snapshot_run_id=result.snapshot_run_id,
                    snapshot_version=result.snapshot_version,
                    deduplicated=True,
                    created_at=result.created_at,
                )

        snapshot = self._snapshot_store.get(session_id)
        if snapshot is None:
            raise LookupError(f"No context snapshot available for session {session_id!r}")

        request_id = client_request_id or f"btw-{uuid.uuid4().hex[:12]}"
        generation = self._generations.get(session_id, 0)

        loop = asyncio.get_running_loop()
        future: asyncio.Future[SideQuestionAnswer] | None = None
        if cache_key is not None:
            future = loop.create_future()
            self._inflight[cache_key] = future

        session_sem = self._session_semaphore(session_id)
        try:
            async with session_sem:
                async with self._global_sem:
                    system_prompt, prompt_messages = self._build_prompt_messages(
                        session_id,
                        snapshot,
                        cleaned,
                    )
                    answer_text = await self._llm_fn(
                        system_prompt,
                        prompt_messages,
                        self._max_output_tokens,
                    )

            now = self._clock()
            response = SideQuestionAnswer(
                request_id=request_id,
                session_id=session_id,
                question=cleaned,
                answer=answer_text,
                snapshot_run_id=snapshot.run_id,
                snapshot_version=snapshot.version,
                deduplicated=False,
                created_at=now,
            )
            self._record_exchange_if_current(
                session_id,
                generation,
                SideQAEntry(question=cleaned, answer=answer_text, created_at=now),
                cache_key,
                response,
            )
            if future is not None and not future.done():
                future.set_result(response)
            return response
        except BaseException as exc:
            if future is not None and not future.done():
                future.set_exception(exc)
            raise
        finally:
            if cache_key is not None:
                self._inflight.pop(cache_key, None)
