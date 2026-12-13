"""Background trigram FTS5 indexer consuming ex_fts_pending."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import zlib
from pathlib import Path
from typing import Any

MAX_DECOMPRESS_BYTES = 4 * 1024 * 1024  # 4 MiB


def decode_body_for_search(
    raw: bytes,
    content_encoding: str | None,
    *,
    max_bytes: int = MAX_DECOMPRESS_BYTES,
) -> bytes:
    """Decode a single gzip or deflate layer up to *max_bytes* for search indexing.

    Wire bytes are never mutated; chained encodings or malformed payloads fall
    back to a bounded slice of *raw*.
    """
    if not raw:
        return b""
    encoding = (content_encoding or "").strip().lower()
    if not encoding or encoding == "identity" or "," in encoding:
        return raw[:max_bytes]

    if encoding in {"gzip", "x-gzip"}:
        out = _decompress_bounded(raw, 16 + zlib.MAX_WBITS, max_bytes)
        if out is not None:
            return out
        return raw[:max_bytes]
    if encoding == "deflate":
        out = _decompress_bounded(raw, zlib.MAX_WBITS, max_bytes)
        if out is not None:
            return out
        raw_out = _decompress_bounded(raw, -zlib.MAX_WBITS, max_bytes)
        if raw_out is not None:
            return raw_out
    return raw[:max_bytes]


def _decompress_bounded(raw: bytes, wbits: int, max_bytes: int) -> bytes | None:
    try:
        decomp = zlib.decompressobj(wbits)
        result = decomp.decompress(raw, max_bytes)
        if len(result) < max_bytes:
            tail = decomp.flush(max_bytes - len(result))
            result += tail[: max_bytes - len(result)]
        return result
    except zlib.error:
        return None


def _bytes_to_searchable_text(data: bytes, max_chars: int = 262_144) -> str:
    if not data:
        return ""
    sample = data[:4096]
    if b"\x00" in sample:
        return ""
    text = data.decode("utf-8", errors="replace")
    return text[:max_chars]


class FTSQueue:
    """Asynchronous background worker syncing ex_fts_pending into FTS5."""

    def __init__(
        self,
        db_path: Path,
        blob_dir: Path,
        *,
        batch_size: int = 64,
        poll_interval: float = 0.05,
        auto_start: bool = True,
    ) -> None:
        self._db_path = Path(db_path)
        self._blob_dir = Path(blob_dir)
        self._batch_size = max(1, batch_size)
        self._poll_interval = poll_interval
        self._wakeup = threading.Event()
        self._stop_event = threading.Event()
        self._idle_cond = threading.Condition()
        self._in_flight = False
        self._fts_available = False
        self._thread: threading.Thread | None = None

        self._init_fts_schema()
        if auto_start:
            self.start()

    @property
    def fts_available(self) -> bool:
        """Whether SQLite FTS5 trigram contentless_delete indexing is active."""
        return self._fts_available

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    def _init_fts_schema(self) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ex_fts_rowids (
                    exchange_id TEXT PRIMARY KEY,
                    fts_rowid INTEGER NOT NULL UNIQUE
                )
                """
            )
            try:
                conn.execute(
                    """
                    CREATE VIRTUAL TABLE IF NOT EXISTS ex_fts USING fts5(
                        exchange_id UNINDEXED,
                        url,
                        headers,
                        body,
                        tokenize='trigram',
                        content='',
                        contentless_delete=1
                    )
                    """
                )
                self._fts_available = True
            except sqlite3.OperationalError:
                self._fts_available = False
            conn.commit()
        finally:
            conn.close()

    def start(self) -> None:
        """Start the background FTS indexing thread (idempotent)."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop,
            name="clearwing-fts-worker",
            daemon=True,
        )
        self._thread.start()
        self.notify()

    def stop(self, timeout: float = 5.0) -> None:
        """Stop the background worker cleanly."""
        self._stop_event.set()
        self._wakeup.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self._thread = None

    def notify(self) -> None:
        """Wake the worker to process newly enqueued rows."""
        self._wakeup.set()

    def wait(self, timeout: float = 30.0) -> bool:
        """Wait until ex_fts_pending is drained for read-after-write consistency."""
        deadline = time.monotonic() + timeout
        self.notify()
        while True:
            if not self._has_pending() and not self._in_flight:
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            if self._thread is None or not self._thread.is_alive():
                self.process_once()
                continue
            with self._idle_cond:
                self._idle_cond.wait(timeout=min(0.05, remaining))

    def _has_pending(self) -> bool:
        conn = self._connect()
        try:
            row = conn.execute("SELECT 1 FROM ex_fts_pending LIMIT 1").fetchone()
            return row is not None
        finally:
            conn.close()

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            processed = self.process_once()
            if processed > 0:
                continue
            with self._idle_cond:
                self._idle_cond.notify_all()
            self._wakeup.wait(timeout=self._poll_interval)
            self._wakeup.clear()
        with self._idle_cond:
            self._idle_cond.notify_all()

    def process_once(self) -> int:
        """Drain up to one batch from ex_fts_pending. Returns rows processed."""
        with self._idle_cond:
            self._in_flight = True
        try:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT exchange_id, op
                    FROM ex_fts_pending
                    ORDER BY enqueued_at ASC
                    LIMIT ?
                    """,
                    (self._batch_size,),
                ).fetchall()
                if not rows:
                    return 0

                for row in rows:
                    ex_id = str(row["exchange_id"])
                    op = str(row["op"])
                    if self._fts_available:
                        if op == "delete":
                            self._delete_fts_row(conn, ex_id)
                        else:
                            self._upsert_fts_row(conn, ex_id)
                    conn.execute("DELETE FROM ex_fts_pending WHERE exchange_id = ?", (ex_id,))
                conn.commit()
                return len(rows)
            finally:
                conn.close()
        finally:
            with self._idle_cond:
                self._in_flight = False
                self._idle_cond.notify_all()

    def _delete_fts_row(self, conn: sqlite3.Connection, exchange_id: str) -> None:
        mapping = conn.execute(
            "SELECT fts_rowid FROM ex_fts_rowids WHERE exchange_id = ?",
            (exchange_id,),
        ).fetchone()
        if mapping is None:
            return
        fts_rowid = int(mapping["fts_rowid"])
        conn.execute("DELETE FROM ex_fts WHERE rowid = ?", (fts_rowid,))
        conn.execute("DELETE FROM ex_fts_rowids WHERE exchange_id = ?", (exchange_id,))

    def _upsert_fts_row(self, conn: sqlite3.Connection, exchange_id: str) -> None:
        self._delete_fts_row(conn, exchange_id)
        ex = conn.execute(
            """
            SELECT url, request_headers, response_headers
            FROM exchanges
            WHERE id = ?
            """,
            (exchange_id,),
        ).fetchone()
        if ex is None:
            return

        headers_text = self._flatten_headers(ex["request_headers"], ex["response_headers"])
        body_text = self._load_searchable_bodies(conn, exchange_id)

        cur = conn.execute(
            "INSERT INTO ex_fts (exchange_id, url, headers, body) VALUES (?, ?, ?, ?)",
            (exchange_id, str(ex["url"] or ""), headers_text, body_text),
        )
        new_rowid = cur.lastrowid
        if new_rowid is not None:
            conn.execute(
                "INSERT OR REPLACE INTO ex_fts_rowids (exchange_id, fts_rowid) VALUES (?, ?)",
                (exchange_id, int(new_rowid)),
            )

    def _flatten_headers(self, req_json: Any, resp_json: Any) -> str:
        parts: list[str] = []
        for raw_json in (req_json, resp_json):
            if not raw_json:
                continue
            try:
                parsed = json.loads(str(raw_json))
            except (ValueError, TypeError):
                continue
            if isinstance(parsed, list):
                for item in parsed:
                    if isinstance(item, list) and len(item) == 2:
                        parts.append(f"{item[0]}: {item[1]}")
            elif isinstance(parsed, dict):
                for k, v in parsed.items():
                    parts.append(f"{k}: {v}")
        return "\n".join(parts)

    def _load_searchable_bodies(self, conn: sqlite3.Connection, exchange_id: str) -> str:
        rows = conn.execute(
            """
            SELECT inline_bytes, blob_hash, content_encoding, preview
            FROM exchange_bodies
            WHERE exchange_id = ?
            """,
            (exchange_id,),
        ).fetchall()
        texts: list[str] = []
        for row in rows:
            raw = self._read_body_bytes(row["inline_bytes"], row["blob_hash"])
            if raw:
                decoded = decode_body_for_search(raw, row["content_encoding"])
                txt = _bytes_to_searchable_text(decoded)
                if txt:
                    texts.append(txt)
            elif row["preview"]:
                texts.append(str(row["preview"]))
        return "\n".join(texts)

    def _read_body_bytes(self, inline_bytes: Any, blob_hash: Any) -> bytes:
        if inline_bytes is not None:
            return bytes(inline_bytes)
        if blob_hash:
            digest = str(blob_hash)
            blob_path = self._blob_dir / "sha256" / digest[:2] / digest
            if blob_path.is_file():
                try:
                    return blob_path.read_bytes()
                except OSError:
                    return b""
        return b""
