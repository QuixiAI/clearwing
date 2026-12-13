"""SQLite WAL traffic store with content-addressed blob spill and FTS5."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import threading
import time
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from clearwing.traffic.fts_queue import FTSQueue, decode_body_for_search

INLINE_BODY_LIMIT = 262_144  # 256 KiB
PREVIEW_BYTES = 8192
MAX_STREAM_MSG_BYTES = 1024 * 1024  # 1 MiB
MAX_STREAM_MESSAGES = 10_000
MAX_STREAM_TOTAL_BYTES = 32 * 1024 * 1024  # 32 MiB

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS exchanges (
    id TEXT PRIMARY KEY,
    created_at REAL NOT NULL,
    method TEXT NOT NULL,
    scheme TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    path TEXT NOT NULL,
    query TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL,
    request_headers TEXT NOT NULL DEFAULT '[]',
    response_status INTEGER NOT NULL DEFAULT 0,
    response_reason TEXT NOT NULL DEFAULT '',
    response_headers TEXT NOT NULL DEFAULT '[]',
    duration_ms REAL NOT NULL DEFAULT 0.0,
    source TEXT NOT NULL DEFAULT 'proxy',
    client_ip TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL DEFAULT 'HTTP/1.1',
    is_replay INTEGER NOT NULL DEFAULT 0,
    tags TEXT NOT NULL DEFAULT '[]',
    timings TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_exchanges_created_at ON exchanges(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_exchanges_host ON exchanges(host);

CREATE TABLE IF NOT EXISTS exchange_bodies (
    exchange_id TEXT NOT NULL,
    direction TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    content_type TEXT NOT NULL DEFAULT '',
    content_encoding TEXT NOT NULL DEFAULT '',
    inline_bytes BLOB,
    blob_hash TEXT,
    preview TEXT NOT NULL DEFAULT '',
    is_binary INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (exchange_id, direction),
    FOREIGN KEY (exchange_id) REFERENCES exchanges(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS blob_refs (
    sha256 TEXT PRIMARY KEY,
    size_bytes INTEGER NOT NULL,
    ref_count INTEGER NOT NULL,
    rel_path TEXT NOT NULL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS stream_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    exchange_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    stream_type TEXT NOT NULL,
    direction TEXT NOT NULL,
    opcode TEXT NOT NULL DEFAULT 'text',
    payload BLOB NOT NULL,
    size_bytes INTEGER NOT NULL,
    truncated INTEGER NOT NULL DEFAULT 0,
    event_type TEXT,
    event_id TEXT,
    created_at REAL NOT NULL,
    FOREIGN KEY (exchange_id) REFERENCES exchanges(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_stream_messages_ex ON stream_messages(exchange_id, seq);

CREATE TABLE IF NOT EXISTS exchange_rewrites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    exchange_id TEXT NOT NULL,
    phase TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    action_type TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    tainted INTEGER NOT NULL DEFAULT 0,
    value_hmac TEXT,
    detail TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    FOREIGN KEY (exchange_id) REFERENCES exchanges(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS raw_tcp_streams (
    id TEXT PRIMARY KEY,
    client_addr TEXT NOT NULL,
    target_host TEXT NOT NULL,
    target_port INTEGER NOT NULL,
    bytes_sent INTEGER NOT NULL DEFAULT 0,
    bytes_recv INTEGER NOT NULL DEFAULT 0,
    started_at REAL NOT NULL,
    ended_at REAL NOT NULL,
    protocol TEXT NOT NULL DEFAULT 'tcp',
    preview_sent BLOB NOT NULL DEFAULT X'',
    preview_recv BLOB NOT NULL DEFAULT X''
);

CREATE TABLE IF NOT EXISTS raw_udp_datagrams (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_addr TEXT NOT NULL,
    target_host TEXT NOT NULL,
    target_port INTEGER NOT NULL,
    direction TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    payload BLOB NOT NULL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS ex_fts_pending (
    exchange_id TEXT PRIMARY KEY,
    op TEXT NOT NULL,
    enqueued_at REAL NOT NULL
);
"""


def _normalize_headers(
    headers: Sequence[tuple[str, str]] | dict[str, str] | None,
) -> list[list[str]]:
    if headers is None:
        return []
    if isinstance(headers, dict):
        return [[str(k), str(v)] for k, v in headers.items()]
    return [[str(k), str(v)] for k, v in headers]


def _find_header_value(headers: Sequence[Sequence[str]], name: str) -> str:
    target = name.lower()
    for pair in headers:
        if len(pair) == 2 and pair[0].lower() == target:
            return pair[1]
    return ""


def _make_preview(raw: bytes, content_encoding: str) -> tuple[str, bool]:
    if not raw:
        return "", False
    decoded = decode_body_for_search(raw, content_encoding)
    sample = decoded[:PREVIEW_BYTES]
    is_binary = b"\x00" in sample[:1024]
    if is_binary:
        return "", True
    return sample.decode("utf-8", errors="replace"), False


def _fts5_escape_trigram(query: str) -> str:
    escaped = query.replace('"', '""')
    return f'"{escaped}"'


class TrafficStore:
    """Persistent SQLite WAL traffic store with blob spilling and FTS5 search."""

    def __init__(
        self,
        db_path: Path,
        blob_dir: Path,
        *,
        auto_start_fts: bool = True,
    ) -> None:
        self._db_path = Path(db_path)
        self._blob_dir = Path(blob_dir)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._blob_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self._db_path), timeout=30.0, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.executescript(_SCHEMA_SQL)
        self._conn.commit()
        self._fts = FTSQueue(self._db_path, self._blob_dir, auto_start=auto_start_fts)

    @property
    def db_path(self) -> Path:
        return self._db_path

    @property
    def blob_dir(self) -> Path:
        return self._blob_dir

    @property
    def fts_queue(self) -> FTSQueue:
        return self._fts

    def close(self) -> None:
        """Stop background FTS worker and close the SQLite connection."""
        self._fts.stop()
        with self._lock:
            self._conn.close()

    def _blob_path(self, sha256_hex: str) -> tuple[Path, str]:
        rel_path = f"sha256/{sha256_hex[:2]}/{sha256_hex}"
        return self._blob_dir / rel_path, rel_path

    def _spill_blob(self, data: bytes, sha256_hex: str) -> str:
        full_path, rel_path = self._blob_path(sha256_hex)
        full_path.parent.mkdir(parents=True, exist_ok=True)
        if not full_path.exists():
            fd, tmp_name = tempfile.mkstemp(prefix=".blob-", dir=str(full_path.parent))
            try:
                view = memoryview(data)
                written = 0
                while written < len(data):
                    written += os.write(fd, view[written:])
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp_name, full_path)

        now = time.time()
        existing = self._conn.execute(
            "SELECT ref_count FROM blob_refs WHERE sha256 = ?",
            (sha256_hex,),
        ).fetchone()
        if existing is None:
            self._conn.execute(
                """
                INSERT INTO blob_refs (sha256, size_bytes, ref_count, rel_path, created_at)
                VALUES (?, ?, 1, ?, ?)
                """,
                (sha256_hex, len(data), rel_path, now),
            )
        else:
            self._conn.execute(
                "UPDATE blob_refs SET ref_count = ref_count + 1 WHERE sha256 = ?",
                (sha256_hex,),
            )
        return sha256_hex

    def _store_body(
        self,
        exchange_id: str,
        direction: str,
        body: bytes,
        headers: Sequence[Sequence[str]],
    ) -> None:
        digest = hashlib.sha256(body).hexdigest()
        content_type = _find_header_value(headers, "content-type")
        content_encoding = _find_header_value(headers, "content-encoding")
        preview, is_binary = _make_preview(body, content_encoding)

        inline_bytes: bytes | None
        blob_hash: str | None
        if len(body) <= INLINE_BODY_LIMIT:
            inline_bytes = body
            blob_hash = None
        else:
            inline_bytes = None
            blob_hash = self._spill_blob(body, digest)

        self._conn.execute(
            """
            INSERT OR REPLACE INTO exchange_bodies (
                exchange_id, direction, size_bytes, sha256, content_type,
                content_encoding, inline_bytes, blob_hash, preview, is_binary
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                exchange_id,
                direction,
                len(body),
                digest,
                content_type,
                content_encoding,
                inline_bytes,
                blob_hash,
                preview,
                1 if is_binary else 0,
            ),
        )

    def record_exchange(
        self,
        *,
        method: str,
        url: str,
        request_headers: Sequence[tuple[str, str]] | dict[str, str] | None = None,
        request_body: bytes = b"",
        response_status: int = 0,
        response_reason: str = "",
        response_headers: Sequence[tuple[str, str]] | dict[str, str] | None = None,
        response_body: bytes = b"",
        duration_ms: float = 0.0,
        source: str = "proxy",
        client_ip: str = "",
        protocol: str = "HTTP/1.1",
        is_replay: bool = False,
        tags: Sequence[str] | None = None,
        timings: dict[str, float] | None = None,
        exchange_id: str | None = None,
        created_at: float | None = None,
        insert_or_ignore: bool = False,
    ) -> str | None:
        """Record an HTTP exchange, spilling oversized bodies and enqueueing FTS."""
        ex_id = exchange_id or f"ex-{uuid.uuid4().hex}"
        ts = created_at if created_at is not None else time.time()
        parts = urlsplit(url)
        scheme = parts.scheme or "http"
        host = parts.hostname or ""
        port = parts.port or (443 if scheme == "https" else 80)
        path = parts.path or "/"
        query = parts.query or ""

        req_hdrs = _normalize_headers(request_headers)
        resp_hdrs = _normalize_headers(response_headers)
        insert_kw = "INSERT OR IGNORE" if insert_or_ignore else "INSERT OR REPLACE"

        with self._lock:
            cur = self._conn.execute(
                f"""
                {insert_kw} INTO exchanges (
                    id, created_at, method, scheme, host, port, path, query, url,
                    request_headers, response_status, response_reason, response_headers,
                    duration_ms, source, client_ip, protocol, is_replay, tags, timings
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ex_id,
                    ts,
                    method.upper(),
                    scheme,
                    host,
                    port,
                    path,
                    query,
                    url,
                    json.dumps(req_hdrs),
                    int(response_status),
                    response_reason,
                    json.dumps(resp_hdrs),
                    float(duration_ms),
                    source,
                    client_ip,
                    protocol,
                    1 if is_replay else 0,
                    json.dumps(list(tags or ())),
                    json.dumps(timings or {}),
                ),
            )
            if insert_or_ignore and cur.rowcount == 0:
                self._conn.commit()
                return None

            self._store_body(ex_id, "request", request_body, req_hdrs)
            self._store_body(ex_id, "response", response_body, resp_hdrs)
            self._conn.execute(
                """
                INSERT OR REPLACE INTO ex_fts_pending (exchange_id, op, enqueued_at)
                VALUES (?, 'upsert', ?)
                """,
                (ex_id, ts),
            )
            self._conn.commit()

        self._fts.notify()
        return ex_id

    def _row_to_exchange(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "created_at": float(row["created_at"]),
            "method": str(row["method"]),
            "scheme": str(row["scheme"]),
            "host": str(row["host"]),
            "port": int(row["port"]),
            "path": str(row["path"]),
            "query": str(row["query"]),
            "url": str(row["url"]),
            "request_headers": json.loads(str(row["request_headers"])),
            "response_status": int(row["response_status"]),
            "response_reason": str(row["response_reason"]),
            "response_headers": json.loads(str(row["response_headers"])),
            "duration_ms": float(row["duration_ms"]),
            "source": str(row["source"]),
            "client_ip": str(row["client_ip"]),
            "protocol": str(row["protocol"]),
            "is_replay": bool(row["is_replay"]),
            "tags": json.loads(str(row["tags"])),
            "timings": json.loads(str(row["timings"])),
        }

    def get_exchange(self, exchange_id: str) -> dict[str, Any] | None:
        """Fetch an exchange record with body metadata."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM exchanges WHERE id = ?",
                (exchange_id,),
            ).fetchone()
            if row is None:
                return None
            ex = self._row_to_exchange(row)
            body_rows = self._conn.execute(
                """
                SELECT direction, size_bytes, sha256, content_type, content_encoding,
                       blob_hash, preview, is_binary
                FROM exchange_bodies
                WHERE exchange_id = ?
                """,
                (exchange_id,),
            ).fetchall()
            bodies: dict[str, dict[str, Any]] = {}
            for brow in body_rows:
                bodies[str(brow["direction"])] = {
                    "size_bytes": int(brow["size_bytes"]),
                    "sha256": str(brow["sha256"]),
                    "content_type": str(brow["content_type"]),
                    "content_encoding": str(brow["content_encoding"]),
                    "blob_hash": brow["blob_hash"],
                    "preview": str(brow["preview"]),
                    "is_binary": bool(brow["is_binary"]),
                }
            ex["bodies"] = bodies
            return ex

    def list_exchanges(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        host: str | None = None,
    ) -> list[dict[str, Any]]:
        """List recorded exchanges ordered newest first."""
        with self._lock:
            if host:
                rows = self._conn.execute(
                    """
                    SELECT * FROM exchanges
                    WHERE host = ?
                    ORDER BY created_at DESC
                    LIMIT ? OFFSET ?
                    """,
                    (host, limit, offset),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT * FROM exchanges
                    ORDER BY created_at DESC
                    LIMIT ? OFFSET ?
                    """,
                    (limit, offset),
                ).fetchall()
            return [self._row_to_exchange(r) for r in rows]

    def read_body(
        self,
        exchange_id: str,
        direction: str,
        *,
        offset: int = 0,
        limit: int | None = None,
    ) -> bytes:
        """Read unmodified wire bytes for an exchange's request or response body."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT inline_bytes, blob_hash
                FROM exchange_bodies
                WHERE exchange_id = ? AND direction = ?
                """,
                (exchange_id, direction),
            ).fetchone()
            if row is None:
                return b""
            if row["inline_bytes"] is not None:
                raw = bytes(row["inline_bytes"])
                end = None if limit is None else offset + limit
                return raw[offset:end]
            blob_hash = row["blob_hash"]
            if not blob_hash:
                return b""
            blob_path, _ = self._blob_path(str(blob_hash))

        if not blob_path.is_file():
            return b""
        with blob_path.open("rb") as fh:
            if offset > 0:
                fh.seek(offset)
            return fh.read() if limit is None else fh.read(limit)

    def delete_exchange(self, exchange_id: str) -> bool:
        """Delete an exchange, decrementing blob refcounts and removing unused blobs."""
        blobs_to_unlink: list[Path] = []
        with self._lock:
            body_rows = self._conn.execute(
                """
                SELECT blob_hash FROM exchange_bodies
                WHERE exchange_id = ? AND blob_hash IS NOT NULL
                """,
                (exchange_id,),
            ).fetchall()
            cur = self._conn.execute("DELETE FROM exchanges WHERE id = ?", (exchange_id,))
            if cur.rowcount == 0:
                return False

            for brow in body_rows:
                digest = str(brow["blob_hash"])
                ref_row = self._conn.execute(
                    "SELECT ref_count, rel_path FROM blob_refs WHERE sha256 = ?",
                    (digest,),
                ).fetchone()
                if ref_row is None:
                    continue
                new_count = int(ref_row["ref_count"]) - 1
                if new_count <= 0:
                    self._conn.execute("DELETE FROM blob_refs WHERE sha256 = ?", (digest,))
                    blobs_to_unlink.append(self._blob_dir / str(ref_row["rel_path"]))
                else:
                    self._conn.execute(
                        "UPDATE blob_refs SET ref_count = ? WHERE sha256 = ?",
                        (new_count, digest),
                    )

            self._conn.execute(
                """
                INSERT OR REPLACE INTO ex_fts_pending (exchange_id, op, enqueued_at)
                VALUES (?, 'delete', ?)
                """,
                (exchange_id, time.time()),
            )
            self._conn.commit()

        for path in blobs_to_unlink:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
        self._fts.notify()
        return True

    def search_exchanges(
        self,
        query: str,
        *,
        limit: int = 50,
        wait_fts: bool = True,
        wait_timeout: float = 30.0,
    ) -> list[dict[str, Any]]:
        """Search exchanges across URL, headers, and decoded text bodies."""
        term = query.strip()
        if not term:
            return self.list_exchanges(limit=limit)

        if wait_fts:
            self._fts.wait(timeout=wait_timeout)

        if self._fts.fts_available and len(term) >= 3:
            matched_ids = self._search_fts5(term, limit)
            if matched_ids is not None:
                return self._fetch_by_ids(matched_ids)

        return self._search_like(term, limit)

    def _search_fts5(self, term: str, limit: int) -> list[str] | None:
        fts_query = _fts5_escape_trigram(term)
        with self._lock:
            try:
                rows = self._conn.execute(
                    """
                    SELECT m.exchange_id
                    FROM ex_fts f
                    JOIN ex_fts_rowids m ON m.fts_rowid = f.rowid
                    WHERE ex_fts MATCH ?
                    LIMIT ?
                    """,
                    (fts_query, limit),
                ).fetchall()
                return [str(r["exchange_id"]) for r in rows]
            except sqlite3.OperationalError:
                return None

    def _fetch_by_ids(self, ids: Sequence[str]) -> list[dict[str, Any]]:
        if not ids:
            return []
        placeholders = ",".join("?" for _ in ids)
        with self._lock:
            sql = (
                "SELECT * FROM exchanges WHERE id IN ("  # noqa: S608
                + placeholders
                + ") ORDER BY created_at DESC"
            )
            rows = self._conn.execute(sql, tuple(ids)).fetchall()
            return [self._row_to_exchange(r) for r in rows]

    def _search_like(self, term: str, limit: int) -> list[dict[str, Any]]:
        pattern = f"%{term}%"
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT DISTINCT e.*
                FROM exchanges e
                LEFT JOIN exchange_bodies b ON b.exchange_id = e.id
                WHERE e.url LIKE ?
                   OR e.request_headers LIKE ?
                   OR e.response_headers LIKE ?
                   OR b.preview LIKE ?
                ORDER BY e.created_at DESC
                LIMIT ?
                """,
                (pattern, pattern, pattern, pattern, limit),
            ).fetchall()
            return [self._row_to_exchange(r) for r in rows]

    def record_stream_message(
        self,
        exchange_id: str,
        *,
        stream_type: str,
        direction: str,
        payload: bytes,
        opcode: str = "text",
        event_type: str | None = None,
        event_id: str | None = None,
        max_msg_bytes: int = MAX_STREAM_MSG_BYTES,
        max_messages: int = MAX_STREAM_MESSAGES,
        max_total_bytes: int = MAX_STREAM_TOTAL_BYTES,
    ) -> bool:
        """Record a bounded WS/SSE message; track drops in a synthetic meta row."""
        now = time.time()
        truncated = 0
        stored_payload = payload
        if len(stored_payload) > max_msg_bytes:
            stored_payload = stored_payload[:max_msg_bytes]
            truncated = 1

        with self._lock:
            stats = self._conn.execute(
                """
                SELECT COUNT(*) AS cnt, COALESCE(SUM(size_bytes), 0) AS total_bytes
                FROM stream_messages
                WHERE exchange_id = ? AND stream_type != 'meta'
                """,
                (exchange_id,),
            ).fetchone()
            cnt = int(stats["cnt"])
            total_bytes = int(stats["total_bytes"])

            if cnt >= max_messages or (total_bytes + len(stored_payload)) > max_total_bytes:
                self._increment_stream_meta_drop(exchange_id, len(payload), now)
                self._conn.commit()
                return False

            self._conn.execute(
                """
                INSERT INTO stream_messages (
                    exchange_id, seq, stream_type, direction, opcode, payload,
                    size_bytes, truncated, event_type, event_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    exchange_id,
                    cnt + 1,
                    stream_type,
                    direction,
                    opcode,
                    stored_payload,
                    len(stored_payload),
                    truncated,
                    event_type,
                    event_id,
                    now,
                ),
            )
            self._conn.commit()
            return True

    def _increment_stream_meta_drop(
        self, exchange_id: str, dropped_bytes: int, now: float
    ) -> None:
        meta_row = self._conn.execute(
            """
            SELECT id, payload FROM stream_messages
            WHERE exchange_id = ? AND stream_type = 'meta'
            LIMIT 1
            """,
            (exchange_id,),
        ).fetchone()
        if meta_row is None:
            meta = {"dropped_messages": 1, "dropped_bytes": dropped_bytes}
            encoded = json.dumps(meta).encode("utf-8")
            self._conn.execute(
                """
                INSERT INTO stream_messages (
                    exchange_id, seq, stream_type, direction, opcode, payload,
                    size_bytes, truncated, event_type, event_id, created_at
                ) VALUES (?, -1, 'meta', 'meta', 'meta', ?, ?, 0, 'dropped', NULL, ?)
                """,
                (exchange_id, encoded, len(encoded), now),
            )
        else:
            meta = json.loads(bytes(meta_row["payload"]).decode("utf-8"))
            meta["dropped_messages"] = int(meta.get("dropped_messages", 0)) + 1
            meta["dropped_bytes"] = int(meta.get("dropped_bytes", 0)) + dropped_bytes
            encoded = json.dumps(meta).encode("utf-8")
            self._conn.execute(
                """
                UPDATE stream_messages
                SET payload = ?, size_bytes = ?, created_at = ?
                WHERE id = ?
                """,
                (encoded, len(encoded), now, int(meta_row["id"])),
            )

    def get_stream_messages(self, exchange_id: str) -> list[dict[str, Any]]:
        """Retrieve stream messages (and any synthetic meta row) for an exchange."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM stream_messages
                WHERE exchange_id = ?
                ORDER BY id ASC
                """,
                (exchange_id,),
            ).fetchall()
            return [
                {
                    "id": int(r["id"]),
                    "exchange_id": str(r["exchange_id"]),
                    "seq": int(r["seq"]),
                    "stream_type": str(r["stream_type"]),
                    "direction": str(r["direction"]),
                    "opcode": str(r["opcode"]),
                    "payload": bytes(r["payload"]),
                    "size_bytes": int(r["size_bytes"]),
                    "truncated": bool(r["truncated"]),
                    "event_type": r["event_type"],
                    "event_id": r["event_id"],
                    "created_at": float(r["created_at"]),
                }
                for r in rows
            ]

    def record_raw_tcp(
        self,
        *,
        client_addr: str,
        target_host: str,
        target_port: int,
        bytes_sent: int,
        bytes_recv: int,
        started_at: float,
        ended_at: float,
        protocol: str = "tcp",
        preview_sent: bytes = b"",
        preview_recv: bytes = b"",
        stream_id: str | None = None,
    ) -> str:
        """Record a raw TCP stream (e.g. SOCKS5 CONNECT)."""
        sid = stream_id or f"tcp-{uuid.uuid4().hex}"
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO raw_tcp_streams (
                    id, client_addr, target_host, target_port, bytes_sent, bytes_recv,
                    started_at, ended_at, protocol, preview_sent, preview_recv
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sid,
                    client_addr,
                    target_host,
                    int(target_port),
                    int(bytes_sent),
                    int(bytes_recv),
                    float(started_at),
                    float(ended_at),
                    protocol,
                    preview_sent[:PREVIEW_BYTES],
                    preview_recv[:PREVIEW_BYTES],
                ),
            )
            self._conn.commit()
        return sid

    def list_raw_tcp_streams(self, *, limit: int = 100) -> list[dict[str, Any]]:
        """List recorded raw TCP streams."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM raw_tcp_streams ORDER BY started_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def record_raw_udp(
        self,
        *,
        client_addr: str,
        target_host: str,
        target_port: int,
        direction: str,
        payload: bytes,
        created_at: float | None = None,
    ) -> int:
        """Record a raw UDP datagram (e.g. SOCKS5 UDP ASSOCIATE)."""
        ts = created_at if created_at is not None else time.time()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO raw_udp_datagrams (
                    client_addr, target_host, target_port, direction,
                    size_bytes, payload, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    client_addr,
                    target_host,
                    int(target_port),
                    direction,
                    len(payload),
                    payload[:PREVIEW_BYTES],
                    ts,
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid or 0)

    def list_raw_udp_datagrams(self, *, limit: int = 100) -> list[dict[str, Any]]:
        """List recorded raw UDP datagrams."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM raw_udp_datagrams ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def record_rewrite(
        self,
        *,
        exchange_id: str,
        phase: str,
        rule_id: str,
        action_type: str,
        target: str = "",
        tainted: bool = False,
        value_hmac: str | None = None,
        detail: str = "",
        created_at: float | None = None,
    ) -> int:
        """Record a rewrite trace audit row for an exchange."""
        ts = created_at if created_at is not None else time.time()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO exchange_rewrites (
                    exchange_id, phase, rule_id, action_type, target,
                    tainted, value_hmac, detail, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    exchange_id,
                    phase,
                    rule_id,
                    action_type,
                    target,
                    1 if tainted else 0,
                    value_hmac,
                    detail,
                    ts,
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid or 0)
