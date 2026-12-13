"""Inbound ChatBridge with default-deny allowlists, SQLite WAL state, and nonce approvals."""

from __future__ import annotations

import hashlib
import secrets
import sqlite3
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from clearwing.chatbridge.outbound import filter_outbound_text

DEFAULT_MAX_UPDATE_AGE_SECONDS = 120.0
DEFAULT_APPROVAL_TTL_SECONDS = 1800.0
DEFAULT_MAX_REFUSED_CHATS = 1024


def hash_approval_nonce(nonce: str) -> str:
    """Return the SHA-256 hex digest of a raw approval nonce."""
    return hashlib.sha256(nonce.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class InboundUpdate:
    """Normalized inbound chat update from an external messaging platform."""

    update_id: int
    chat_id: str
    user_id: str
    text: str
    timestamp: float
    channel: str = "default"
    callback_nonce: str | None = None
    callback_decision: str | None = None


@dataclass(frozen=True)
class ApprovalRecord:
    """Stored remote approval metadata (contains only `sha256(nonce)`, never the raw nonce)."""

    nonce_sha256: str
    approval_id: str
    task_id: str
    chat_id: str
    user_id: str
    created_at: float
    expires_at: float
    spent_at: float | None
    decision: str | None


@dataclass(frozen=True)
class ApprovalResult:
    """Outcome of a remote approval response attempt."""

    accepted: bool
    reason: str
    approval_id: str | None = None
    task_id: str | None = None
    decision: str | None = None


@dataclass(frozen=True)
class ChatBridgeHandlers:
    """Callbacks wiring ChatBridge commands to the Clearwing runtime."""

    list_tasks: Callable[[], Sequence[str]] | None = None
    pause_task: Callable[[str], str] | None = None
    resume_task: Callable[[str], str] | None = None
    get_findings: Callable[[str], str] | None = None
    route_message: Callable[[str, str, str], str] | None = None
    on_approval: Callable[[str, str, str], None] | None = None


class ChatBridgeStore:
    """SQLite WAL persistence for update cursors, per-chat task selection, and approval nonces."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS bridge_cursors (
                    channel TEXT PRIMARY KEY,
                    last_update_id INTEGER NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS chat_task_selections (
                    chat_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS approval_nonces (
                    nonce_sha256 TEXT PRIMARY KEY,
                    approval_id TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    chat_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    spent_at REAL,
                    decision TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_approval_nonces_expires
                    ON approval_nonces (expires_at);
                """
            )
            self._conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    def get_cursor(self, channel: str = "default") -> int:
        """Return the last committed `update_id` for ``channel`` (0 if none)."""
        with self._lock:
            row = self._conn.execute(
                "SELECT last_update_id FROM bridge_cursors WHERE channel = ?",
                (channel,),
            ).fetchone()
            return int(row["last_update_id"]) if row is not None else 0

    def commit_cursor(
        self,
        channel: str,
        update_id: int,
        *,
        now: float | None = None,
    ) -> bool:
        """Atomically advance the committed cursor if `update_id` is newer than stored.

        Returns True if the update is new and the cursor advanced, False if duplicate/stale.
        """
        ts = time.time() if now is None else now
        with self._lock:
            current = self.get_cursor(channel)
            if update_id <= current:
                return False
            self._conn.execute(
                """
                INSERT INTO bridge_cursors (channel, last_update_id, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(channel) DO UPDATE SET
                    last_update_id = excluded.last_update_id,
                    updated_at = excluded.updated_at
                WHERE excluded.last_update_id > bridge_cursors.last_update_id
                """,
                (channel, update_id, ts),
            )
            self._conn.commit()
            return True

    def set_selected_task(
        self,
        chat_id: str,
        task_id: str,
        *,
        now: float | None = None,
    ) -> None:
        """Persist the selected task ID for ``chat_id``."""
        ts = time.time() if now is None else now
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO chat_task_selections (chat_id, task_id, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(chat_id) DO UPDATE SET
                    task_id = excluded.task_id,
                    updated_at = excluded.updated_at
                """,
                (chat_id, task_id, ts),
            )
            self._conn.commit()

    def get_selected_task(self, chat_id: str) -> str | None:
        """Return the persisted selected task ID for ``chat_id``, if any."""
        with self._lock:
            row = self._conn.execute(
                "SELECT task_id FROM chat_task_selections WHERE chat_id = ?",
                (chat_id,),
            ).fetchone()
            return str(row["task_id"]) if row is not None else None

    def store_approval_nonce(
        self,
        *,
        nonce_sha256: str,
        approval_id: str,
        task_id: str,
        chat_id: str,
        user_id: str,
        created_at: float,
        expires_at: float,
    ) -> None:
        """Store ONLY the SHA-256 digest of a freshly issued approval nonce."""
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO approval_nonces (
                    nonce_sha256, approval_id, task_id, chat_id, user_id,
                    created_at, expires_at, spent_at, decision
                ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL)
                """,
                (nonce_sha256, approval_id, task_id, chat_id, user_id, created_at, expires_at),
            )
            self._conn.commit()

    def get_approval_by_hash(self, nonce_sha256: str) -> ApprovalRecord | None:
        """Return stored approval metadata by SHA-256 hash."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM approval_nonces WHERE nonce_sha256 = ?",
                (nonce_sha256,),
            ).fetchone()
            if row is None:
                return None
            return ApprovalRecord(
                nonce_sha256=str(row["nonce_sha256"]),
                approval_id=str(row["approval_id"]),
                task_id=str(row["task_id"]),
                chat_id=str(row["chat_id"]),
                user_id=str(row["user_id"]),
                created_at=float(row["created_at"]),
                expires_at=float(row["expires_at"]),
                spent_at=float(row["spent_at"]) if row["spent_at"] is not None else None,
                decision=str(row["decision"]) if row["decision"] is not None else None,
            )

    def spend_approval_nonce(
        self,
        nonce_sha256: str,
        decision: str,
        *,
        now: float,
    ) -> bool:
        """Atomically spend an unexpired, unspent approval nonce in a single SQL UPDATE."""
        with self._lock:
            cursor = self._conn.execute(
                """
                UPDATE approval_nonces
                SET spent_at = ?, decision = ?
                WHERE nonce_sha256 = ? AND spent_at IS NULL AND expires_at > ?
                """,
                (now, decision, nonce_sha256, now),
            )
            self._conn.commit()
            return cursor.rowcount == 1


class ChatBridge:
    """Default-deny inbound command and remote-approval bridge."""

    def __init__(
        self,
        store: ChatBridgeStore,
        *,
        allowed_chats: Iterable[str] = (),
        allowed_users: Iterable[str] = (),
        handlers: ChatBridgeHandlers | None = None,
        max_update_age_seconds: float = DEFAULT_MAX_UPDATE_AGE_SECONDS,
        approval_ttl_seconds: float = DEFAULT_APPROVAL_TTL_SECONDS,
        max_refused_chats: int = DEFAULT_MAX_REFUSED_CHATS,
        share_text: bool = False,
        extra_secrets: Sequence[str] = (),
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.store = store
        self._allowed_chats: set[str] = {str(c) for c in allowed_chats}
        self._allowed_users: set[str] = {str(u) for u in allowed_users}
        self._handlers = handlers if handlers is not None else ChatBridgeHandlers()
        self._max_update_age_seconds = max_update_age_seconds
        self._approval_ttl_seconds = approval_ttl_seconds
        self._max_refused_chats = max(1, max_refused_chats)
        self._share_text = share_text
        self._extra_secrets = tuple(extra_secrets)
        self._clock: Callable[[], float] = clock or time.time
        self._refused_chats: OrderedDict[str, None] = OrderedDict()

    def is_authorized(self, chat_id: str, user_id: str) -> bool:
        """Return True iff both `chat_id` and `user_id` are explicitly allowlisted."""
        return chat_id in self._allowed_chats and user_id in self._allowed_users

    def revoke_chat(self, chat_id: str) -> None:
        """Remove a chat ID from the live allowlist."""
        self._allowed_chats.discard(chat_id)

    def revoke_user(self, user_id: str) -> None:
        """Remove a user ID from the live allowlist."""
        self._allowed_users.discard(user_id)

    def refused_chat_count(self) -> int:
        """Return the number of currently tracked refused chat IDs (bounded at 1024)."""
        return len(self._refused_chats)

    def _record_refusal_and_reply(self, chat_id: str) -> str | None:
        if chat_id in self._refused_chats:
            self._refused_chats.move_to_end(chat_id)
            return None
        self._refused_chats[chat_id] = None
        while len(self._refused_chats) > self._max_refused_chats:
            self._refused_chats.popitem(last=False)
        return f"Unauthorized. Your chat ID is {chat_id}."

    def create_approval(
        self,
        approval_id: str,
        task_id: str,
        chat_id: str,
        user_id: str,
    ) -> str:
        """Issue a random approval nonce and persist only its SHA-256 hash with a 30m TTL."""
        now = self._clock()
        nonce = secrets.token_urlsafe(24)
        self.store.store_approval_nonce(
            nonce_sha256=hash_approval_nonce(nonce),
            approval_id=approval_id,
            task_id=task_id,
            chat_id=chat_id,
            user_id=user_id,
            created_at=now,
            expires_at=now + self._approval_ttl_seconds,
        )
        return nonce

    def handle_approval_response(
        self,
        nonce: str,
        decision: str,
        *,
        chat_id: str,
        user_id: str,
        update_id: int | None = None,
        timestamp: float | None = None,
        channel: str = "default",
    ) -> ApprovalResult:
        """Process a remote approval callback with cursor commit, age check, and late auth check."""
        now = self._clock()
        if update_id is not None:
            if not self.store.commit_cursor(channel, update_id, now=now):
                return ApprovalResult(accepted=False, reason="duplicate_update")

        if timestamp is not None and (now - timestamp) > self._max_update_age_seconds:
            return ApprovalResult(accepted=False, reason="stale_update")

        # Late-answer authorization re-check: verify live allowlists before spending.
        if not self.is_authorized(chat_id, user_id):
            return ApprovalResult(accepted=False, reason="unauthorized")

        digest = hash_approval_nonce(nonce)
        record = self.store.get_approval_by_hash(digest)
        if record is None:
            return ApprovalResult(accepted=False, reason="unknown_nonce")
        if record.chat_id != chat_id or record.user_id != user_id:
            return ApprovalResult(accepted=False, reason="sender_mismatch")

        spent = self.store.spend_approval_nonce(digest, decision, now=now)
        if not spent:
            return ApprovalResult(accepted=False, reason="expired_or_already_spent")

        if self._handlers.on_approval is not None:
            self._handlers.on_approval(record.approval_id, record.task_id, decision)

        return ApprovalResult(
            accepted=True,
            reason="ok",
            approval_id=record.approval_id,
            task_id=record.task_id,
            decision=decision,
        )

    def handle_update(self, update: InboundUpdate) -> str | None:
        """Process an inbound update: commit cursor first, drop stale, enforce auth, dispatch."""
        now = self._clock()
        if not self.store.commit_cursor(update.channel, update.update_id, now=now):
            return None

        if (now - update.timestamp) > self._max_update_age_seconds:
            return None

        if not self.is_authorized(update.chat_id, update.user_id):
            return self._record_refusal_and_reply(update.chat_id)

        if update.callback_nonce is not None and update.callback_decision is not None:
            result = self.handle_approval_response(
                update.callback_nonce,
                update.callback_decision,
                chat_id=update.chat_id,
                user_id=update.user_id,
            )
            return (
                f"Approval {result.approval_id}: {result.decision}"
                if result.accepted
                else f"Approval rejected: {result.reason}"
            )

        text = update.text.strip()
        if not text:
            return None
        if text.startswith("/"):
            return self._dispatch_command(update.chat_id, update.user_id, text)
        return self._route_plain_text(update.chat_id, update.user_id, text)

    def _dispatch_command(self, chat_id: str, user_id: str, text: str) -> str:
        parts = text.split(maxsplit=1)
        cmd = parts[0].lower().split("@", 1)[0]
        arg = parts[1].strip() if len(parts) > 1 else ""

        if cmd == "/help":
            return (
                "Commands: /tasks, /task <id>, /pause, /resume, /findings, /whoami, /help. "
                "Plain text routes to your selected task."
            )
        if cmd == "/whoami":
            selected = self.store.get_selected_task(chat_id) or "none"
            return f"chat_id={chat_id} user_id={user_id} selected_task={selected}"
        if cmd == "/tasks":
            tasks = self._handlers.list_tasks() if self._handlers.list_tasks else ()
            return "Tasks: " + ", ".join(tasks) if tasks else "No active tasks."
        if cmd == "/task":
            if not arg:
                return "Usage: /task <id>"
            self.store.set_selected_task(chat_id, arg, now=self._clock())
            return f"Selected task: {arg}"
        if cmd in {"/pause", "/resume", "/findings"}:
            return self._dispatch_task_command(chat_id, cmd)
        return f"Unknown command: {cmd}. Use /help for available commands."

    def _dispatch_task_command(self, chat_id: str, cmd: str) -> str:
        task_id = self.store.get_selected_task(chat_id)
        if not task_id:
            return "No task selected. Use /task <id> first."

        if cmd == "/pause":
            if self._handlers.pause_task is None:
                return f"Paused task {task_id}."
            return self._handlers.pause_task(task_id)
        if cmd == "/resume":
            if self._handlers.resume_task is None:
                return f"Resumed task {task_id}."
            return self._handlers.resume_task(task_id)

        raw_findings = (
            self._handlers.get_findings(task_id)
            if self._handlers.get_findings is not None
            else f"No findings for {task_id}."
        )
        return filter_outbound_text(
            raw_findings,
            share_text=self._share_text,
            extra_secrets=self._extra_secrets,
        )

    def _route_plain_text(self, chat_id: str, user_id: str, text: str) -> str:
        task_id = self.store.get_selected_task(chat_id)
        if not task_id:
            return "No task selected. Use /task <id> first."
        if self._handlers.route_message is None:
            return f"Routed message to task {task_id}."
        reply = self._handlers.route_message(task_id, user_id, text)
        return filter_outbound_text(
            reply,
            share_text=self._share_text,
            extra_secrets=self._extra_secrets,
        )
