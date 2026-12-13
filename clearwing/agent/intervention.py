"""Individual worker pause, idempotent steering, and detached transcript resumption."""

from __future__ import annotations

import asyncio
import copy
import inspect
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

MAX_INTERVENTION_MESSAGE_CHARS = 4000

WorkerStatus = Literal["running", "paused", "resumed_detached", "completed", "failed"]
PauseHook = Callable[[], Awaitable[None] | None]
DetachedWorkerRunner = Callable[
    [str, str, list[dict[str, Any]], list["InterventionRequest"]],
    Awaitable[Any],
]


@dataclass(frozen=True)
class InterventionRequest:
    """Operator steering message targeted at an individual worker."""

    request_id: str
    task_id: str
    worker_id: str
    message: str
    created_at: float = field(default_factory=time.time)

    def __post_init__(self) -> None:
        if not self.request_id.strip():
            raise ValueError("request_id must be non-empty")
        if not self.task_id.strip():
            raise ValueError("task_id must be non-empty")
        if not self.worker_id.strip():
            raise ValueError("worker_id must be non-empty")
        if not self.message or not self.message.strip():
            raise ValueError("message must be non-empty")
        if len(self.message) > MAX_INTERVENTION_MESSAGE_CHARS:
            raise ValueError(
                f"Intervention message exceeds {MAX_INTERVENTION_MESSAGE_CHARS} characters "
                f"(got {len(self.message)})"
            )


@dataclass
class ManagedWorker:
    """Tracked runtime state for an individual worker under intervention control."""

    task_id: str
    worker_id: str
    status: WorkerStatus = "running"
    transcript: list[dict[str, Any]] = field(default_factory=list)
    queued_steers: list[InterventionRequest] = field(default_factory=list)
    pause_event: asyncio.Event = field(default_factory=asyncio.Event)
    on_pause: PauseHook | None = None
    detached_task: asyncio.Task[Any] | None = None
    paused_at: float | None = None


class WorkerInterventionManager:
    """Coordinates individual worker pausing, steering, and detached resumption."""

    def __init__(self, *, clock: Callable[[], float] | None = None) -> None:
        self._clock: Callable[[], float] = clock or time.time
        self._workers: dict[tuple[str, str], ManagedWorker] = {}
        self._seen_request_ids: set[str] = set()
        self._detached_tasks: set[asyncio.Task[Any]] = set()

    def register_worker(
        self,
        task_id: str,
        worker_id: str,
        *,
        transcript: Sequence[dict[str, Any]] = (),
        on_pause: PauseHook | None = None,
    ) -> ManagedWorker:
        """Register or update a running worker with its current transcript."""
        key = (task_id, worker_id)
        existing = self._workers.get(key)
        copied_transcript = [copy.deepcopy(msg) for msg in transcript]
        if existing is not None:
            existing.transcript = copied_transcript
            if on_pause is not None:
                existing.on_pause = on_pause
            return existing

        worker = ManagedWorker(
            task_id=task_id,
            worker_id=worker_id,
            status="running",
            transcript=copied_transcript,
            on_pause=on_pause,
        )
        self._workers[key] = worker
        return worker

    def update_transcript(
        self,
        task_id: str,
        worker_id: str,
        transcript: Sequence[dict[str, Any]],
    ) -> None:
        """Replace the stored transcript snapshot for a registered worker."""
        worker = self._require_worker(task_id, worker_id)
        worker.transcript = [copy.deepcopy(msg) for msg in transcript]

    def get_worker(self, task_id: str, worker_id: str) -> ManagedWorker | None:
        """Return tracked state for a specific worker, or None if unknown."""
        return self._workers.get((task_id, worker_id))

    def _require_worker(self, task_id: str, worker_id: str) -> ManagedWorker:
        worker = self._workers.get((task_id, worker_id))
        if worker is None:
            raise KeyError(f"Unknown worker ({task_id!r}, {worker_id!r})")
        return worker

    async def pause_worker(self, task_id: str, worker_id: str) -> bool:
        """Pause a single running worker without affecting peer workers.

        Returns True if the worker transitioned to paused, False if already paused.
        """
        worker = self._require_worker(task_id, worker_id)
        if worker.status == "paused":
            return False

        worker.status = "paused"
        worker.paused_at = self._clock()
        worker.pause_event.set()
        if worker.on_pause is not None:
            outcome = worker.on_pause()
            if inspect.isawaitable(outcome):
                await outcome
        return True

    def steer_worker(self, request: InterventionRequest) -> bool:
        """Queue an operator steering message for a worker with `request_id` idempotency.

        Returns True when accepted, False when ignored as a duplicate `request_id`.
        """
        if request.request_id in self._seen_request_ids:
            return False

        key = (request.task_id, request.worker_id)
        worker = self._workers.get(key)
        if worker is None:
            worker = self.register_worker(request.task_id, request.worker_id)

        self._seen_request_ids.add(request.request_id)
        worker.queued_steers.append(request)
        return True

    def get_queued_steers(
        self,
        task_id: str,
        worker_id: str,
    ) -> tuple[InterventionRequest, ...]:
        """Return currently queued steering requests for a worker."""
        worker = self._workers.get((task_id, worker_id))
        if worker is None:
            return ()
        return tuple(worker.queued_steers)

    async def resume_detached(
        self,
        task_id: str,
        worker_id: str,
        runner: DetachedWorkerRunner,
        *,
        extra_message: str | None = None,
    ) -> asyncio.Task[Any]:
        """Spawn a detached `asyncio.Task` outside any worker pool concurrency cap.

        The runner receives a deep copy of the worker's transcript and all drained
        queued steering requests.
        """
        worker = self._require_worker(task_id, worker_id)
        if extra_message is not None:
            if len(extra_message) > MAX_INTERVENTION_MESSAGE_CHARS:
                raise ValueError(
                    f"Intervention message exceeds {MAX_INTERVENTION_MESSAGE_CHARS} characters"
                )
            if not extra_message.strip():
                raise ValueError("extra_message must be non-empty when provided")

        drained_steers = list(worker.queued_steers)
        worker.queued_steers.clear()
        transcript_copy = [copy.deepcopy(msg) for msg in worker.transcript]
        if extra_message is not None:
            transcript_copy.append({"role": "user", "content": extra_message})

        worker.pause_event.clear()
        worker.status = "resumed_detached"

        async def _run_detached() -> Any:
            try:
                result = await runner(task_id, worker_id, transcript_copy, drained_steers)
                worker.status = "completed"
                return result
            except BaseException:
                worker.status = "failed"
                raise

        task: asyncio.Task[Any] = asyncio.create_task(
            _run_detached(),
            name=f"clearwing-detached-{task_id}-{worker_id}",
        )
        worker.detached_task = task
        self._detached_tasks.add(task)
        task.add_done_callback(self._detached_tasks.discard)
        return task

    def active_detached_tasks(self) -> tuple[asyncio.Task[Any], ...]:
        """Return currently active detached resumption tasks."""
        return tuple(task for task in self._detached_tasks if not task.done())
