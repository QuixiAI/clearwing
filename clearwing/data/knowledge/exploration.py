"""Dual-graph exploration store backed by SQLite WAL."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Literal


class NodeKind(str, Enum):
    """Kinds of nodes tracked in the exploration graph."""

    GOAL = "goal"
    INTENT = "intent"
    FACT = "fact"
    FINDING = "finding"
    HINT = "hint"


class EdgeKind(str, Enum):
    """Directed relationship kinds between exploration nodes."""

    SPAWNS = "spawns"
    DERIVED_FROM = "derived_from"
    YIELDS = "yields"
    PROVES = "proves"


class NodeStatus(str, Enum):
    """Lifecycle states of an exploration node."""

    OPEN = "open"
    RUNNING = "running"
    SETTLED = "settled"
    BLOCKED = "blocked"
    PAUSED = "paused"
    PROVED = "proved"
    CLOSED = "closed"


NodeOrigin = Literal["human", "agent"]

_VALID_ORIGINS: frozenset[str] = frozenset({"human", "agent"})


@dataclass(frozen=True)
class ExplorationNode:
    """Immutable snapshot of a node in the exploration graph."""

    node_id: str
    task_id: str
    kind: NodeKind
    title: str
    content: str
    status: NodeStatus
    origin: NodeOrigin
    hosts: tuple[str, ...]
    round_index: int
    created_at: float
    updated_at: float


def _normalize_hosts(hosts: Iterable[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    ordered: list[str] = []
    for raw in hosts:
        cleaned = raw.strip()
        if not cleaned:
            continue
        key = cleaned.lower()
        if key not in seen:
            seen.add(key)
            ordered.append(cleaned)
    return tuple(ordered)


class ExplorationGraph:
    """SQLite WAL-backed exploration graph with asset anchor mapping."""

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
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS exploration_nodes (
                    node_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    title TEXT NOT NULL,
                    content TEXT NOT NULL,
                    status TEXT NOT NULL,
                    origin TEXT NOT NULL,
                    hosts_json TEXT NOT NULL,
                    round_index INTEGER NOT NULL,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_exploration_nodes_task
                    ON exploration_nodes (task_id, kind, status);

                CREATE TABLE IF NOT EXISTS exploration_edges (
                    src_id TEXT NOT NULL,
                    dst_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    PRIMARY KEY (src_id, dst_id, kind),
                    FOREIGN KEY (src_id) REFERENCES exploration_nodes (node_id) ON DELETE CASCADE,
                    FOREIGN KEY (dst_id) REFERENCES exploration_nodes (node_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_exploration_edges_src
                    ON exploration_edges (src_id);

                CREATE INDEX IF NOT EXISTS idx_exploration_edges_dst
                    ON exploration_edges (dst_id);

                CREATE TABLE IF NOT EXISTS exploration_anchors (
                    node_id TEXT NOT NULL,
                    asset_id TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    PRIMARY KEY (node_id, asset_id),
                    FOREIGN KEY (node_id) REFERENCES exploration_nodes (node_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_exploration_anchors_asset
                    ON exploration_anchors (asset_id);
                """
            )
            self._conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    @staticmethod
    def _row_to_node(row: sqlite3.Row) -> ExplorationNode:
        raw_hosts = json.loads(str(row["hosts_json"]))
        hosts = tuple(str(h) for h in raw_hosts)
        origin_val = str(row["origin"])
        origin: NodeOrigin = "human" if origin_val == "human" else "agent"
        return ExplorationNode(
            node_id=str(row["node_id"]),
            task_id=str(row["task_id"]),
            kind=NodeKind(str(row["kind"])),
            title=str(row["title"]),
            content=str(row["content"]),
            status=NodeStatus(str(row["status"])),
            origin=origin,
            hosts=hosts,
            round_index=int(row["round_index"]),
            created_at=float(row["created_at"]),
            updated_at=float(row["updated_at"]),
        )

    def add_node(
        self,
        task_id: str,
        kind: NodeKind,
        title: str,
        content: str = "",
        *,
        status: NodeStatus = NodeStatus.OPEN,
        origin: NodeOrigin = "agent",
        hosts: Iterable[str] = (),
        round_index: int = 0,
        node_id: str | None = None,
    ) -> ExplorationNode:
        """Insert a new node into the exploration graph."""
        if origin not in _VALID_ORIGINS:
            raise ValueError(f"Invalid origin: {origin!r}")
        resolved_id = node_id or f"{kind.value}-{uuid.uuid4().hex[:12]}"
        norm_hosts = _normalize_hosts(hosts)
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO exploration_nodes (
                    node_id, task_id, kind, title, content, status, origin,
                    hosts_json, round_index, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    resolved_id,
                    task_id,
                    kind.value,
                    title,
                    content,
                    status.value,
                    origin,
                    json.dumps(list(norm_hosts)),
                    round_index,
                    now,
                    now,
                ),
            )
            self._conn.commit()
        return ExplorationNode(
            node_id=resolved_id,
            task_id=task_id,
            kind=kind,
            title=title,
            content=content,
            status=status,
            origin=origin,
            hosts=norm_hosts,
            round_index=round_index,
            created_at=now,
            updated_at=now,
        )

    def update_status(
        self,
        node_id: str,
        status: NodeStatus,
        *,
        round_index: int | None = None,
        content: str | None = None,
    ) -> ExplorationNode:
        """Update status (and optionally round_index/content) of an existing node."""
        now = time.time()
        with self._lock:
            existing = self.get_node(node_id)
            if existing is None:
                raise KeyError(f"Exploration node not found: {node_id}")
            new_round = existing.round_index if round_index is None else round_index
            new_content = existing.content if content is None else content
            self._conn.execute(
                """
                UPDATE exploration_nodes
                SET status = ?, round_index = ?, content = ?, updated_at = ?
                WHERE node_id = ?
                """,
                (status.value, new_round, new_content, now, node_id),
            )
            self._conn.commit()
            updated = self.get_node(node_id)
            if updated is None:
                raise KeyError(f"Exploration node not found after update: {node_id}")
            return updated

    def add_edge(self, src_id: str, dst_id: str, kind: EdgeKind) -> None:
        """Create a directed edge from ``src_id`` to ``dst_id``."""
        now = time.time()
        with self._lock:
            if self.get_node(src_id) is None:
                raise KeyError(f"Source node not found: {src_id}")
            if self.get_node(dst_id) is None:
                raise KeyError(f"Destination node not found: {dst_id}")
            self._conn.execute(
                """
                INSERT OR IGNORE INTO exploration_edges (src_id, dst_id, kind, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (src_id, dst_id, kind.value, now),
            )
            self._conn.commit()

    def add_anchor(self, node_id: str, asset_id: str) -> None:
        """Link an exploration node to an external asset identifier."""
        now = time.time()
        with self._lock:
            if self.get_node(node_id) is None:
                raise KeyError(f"Exploration node not found: {node_id}")
            self._conn.execute(
                """
                INSERT OR IGNORE INTO exploration_anchors (node_id, asset_id, created_at)
                VALUES (?, ?, ?)
                """,
                (node_id, asset_id, now),
            )
            self._conn.commit()

    def get_node(self, node_id: str) -> ExplorationNode | None:
        """Fetch a single node by ID, or ``None`` if absent."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM exploration_nodes WHERE node_id = ?",
                (node_id,),
            ).fetchone()
            if row is None:
                return None
            return self._row_to_node(row)

    def list_nodes(
        self,
        task_id: str,
        kind: NodeKind | None = None,
        status: NodeStatus | None = None,
    ) -> list[ExplorationNode]:
        """List nodes for ``task_id`` with optional kind and status filters."""
        kind_val = kind.value if kind is not None else None
        status_val = status.value if status is not None else None
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM exploration_nodes
                WHERE task_id = ?
                  AND (? IS NULL OR kind = ?)
                  AND (? IS NULL OR status = ?)
                ORDER BY created_at ASC, rowid ASC
                """,
                (task_id, kind_val, kind_val, status_val, status_val),
            ).fetchall()
            return [self._row_to_node(r) for r in rows]

    def get_ancestors(self, node_id: str) -> list[ExplorationNode]:
        """Return all transitive upstream ancestors of ``node_id``."""
        with self._lock:
            if self.get_node(node_id) is None:
                return []
            visited: set[str] = {node_id}
            queue: deque[str] = deque([node_id])
            ancestors: list[ExplorationNode] = []
            while queue:
                current = queue.popleft()
                rows = self._conn.execute(
                    """
                    SELECT DISTINCT n.*
                    FROM exploration_edges e
                    JOIN exploration_nodes n ON n.node_id = e.src_id
                    WHERE e.dst_id = ?
                    ORDER BY n.created_at ASC, n.rowid ASC
                    """,
                    (current,),
                ).fetchall()
                for row in rows:
                    anc_id = str(row["node_id"])
                    if anc_id not in visited:
                        visited.add(anc_id)
                        ancestors.append(self._row_to_node(row))
                        queue.append(anc_id)
            return ancestors

    def get_children(self, node_id: str) -> list[ExplorationNode]:
        """Return all direct downstream children of ``node_id``."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT DISTINCT n.*
                FROM exploration_edges e
                JOIN exploration_nodes n ON n.node_id = e.dst_id
                WHERE e.src_id = ?
                ORDER BY n.created_at ASC, n.rowid ASC
                """,
                (node_id,),
            ).fetchall()
            return [self._row_to_node(r) for r in rows]

    def get_anchored_assets(self, node_id: str) -> list[str]:
        """Return all asset IDs anchored to ``node_id``."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT asset_id FROM exploration_anchors
                WHERE node_id = ?
                ORDER BY created_at ASC, rowid ASC
                """,
                (node_id,),
            ).fetchall()
            return [str(r["asset_id"]) for r in rows]

    def get_asset_coverage_nodes(self, asset_id: str) -> list[ExplorationNode]:
        """Return all exploration nodes anchored to ``asset_id``."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT n.*
                FROM exploration_anchors a
                JOIN exploration_nodes n ON n.node_id = a.node_id
                WHERE a.asset_id = ?
                ORDER BY n.created_at ASC, n.rowid ASC
                """,
                (asset_id,),
            ).fetchall()
            return [self._row_to_node(r) for r in rows]
