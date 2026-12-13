"""Fail-closed versioned SQLite schema migrations."""

from __future__ import annotations

import hashlib
import sqlite3
import time
from collections.abc import Sequence
from dataclasses import dataclass


class MigrationError(RuntimeError):
    """Raised when a schema migration invariant is violated or execution fails."""


@dataclass(frozen=True)
class MigrationSpec:
    """Immutable specification for a single versioned SQLite migration."""

    version: int
    name: str
    sql: str

    def __post_init__(self) -> None:
        if self.version < 1:
            raise ValueError(f"Migration version must be >= 1, got {self.version}")
        if not self.name or not self.name.strip():
            raise ValueError("Migration name must be non-empty")
        if not self.sql or not self.sql.strip():
            raise ValueError("Migration SQL must be non-empty")

    @property
    def sha256(self) -> str:
        """Return the hex-encoded SHA-256 digest of the migration SQL."""
        return hashlib.sha256(self.sql.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AppliedMigration:
    """Row representation of an already-applied migration in ``schema_migrations``."""

    version: int
    name: str
    sha256: str
    applied_at: float


_CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    applied_at REAL NOT NULL
)
"""


def _consume_quoted(sql: str, pos: int, quote: str) -> int:
    """Advance past a single- or double-quoted SQL literal/identifier."""
    n = len(sql)
    pos += 1
    while pos < n:
        if sql[pos] == quote:
            if pos + 1 < n and sql[pos + 1] == quote:
                pos += 2
                continue
            return pos + 1
        pos += 1
    return n


def _split_sql_statements(sql: str) -> list[str]:
    """Split a multi-statement SQL string into individual executable statements.

    Handles single/double quotes, ``--`` line comments, ``/* ... */`` block comments,
    and ``BEGIN ... END`` blocks (such as triggers) so statements can run inside an
    explicit transaction without relying on ``Connection.executescript``.
    """
    statements: list[str] = []
    buf: list[str] = []
    pos = 0
    n = len(sql)
    begin_depth = 0

    while pos < n:
        ch = sql[pos]
        if ch in ("'", '"'):
            end = _consume_quoted(sql, pos, ch)
            buf.append(sql[pos:end])
            pos = end
            continue
        if ch == "-" and pos + 1 < n and sql[pos + 1] == "-":
            end = sql.find("\n", pos)
            end = n if end == -1 else end + 1
            buf.append(sql[pos:end])
            pos = end
            continue
        if ch == "/" and pos + 1 < n and sql[pos + 1] == "*":
            end = sql.find("*/", pos + 2)
            end = n if end == -1 else end + 2
            buf.append(sql[pos:end])
            pos = end
            continue
        if ch.isalpha() or ch == "_":
            start = pos
            while pos < n and (sql[pos].isalnum() or sql[pos] == "_"):
                pos += 1
            word = sql[start:pos]
            upper = word.upper()
            if upper == "BEGIN":
                begin_depth += 1
            elif upper == "END" and begin_depth > 0:
                begin_depth -= 1
            buf.append(word)
            continue
        if ch == ";" and begin_depth == 0:
            stmt = "".join(buf).strip()
            if stmt:
                statements.append(stmt)
            buf.clear()
            pos += 1
            continue
        buf.append(ch)
        pos += 1

    trailing = "".join(buf).strip()
    if trailing:
        statements.append(trailing)
    return statements


class MigrationRunner:
    """Fail-closed runner for versioned SQLite schema migrations."""

    def __init__(self, migrations: Sequence[MigrationSpec]) -> None:
        seen_versions: set[int] = set()
        for spec in migrations:
            if spec.version in seen_versions:
                raise MigrationError(f"Duplicate migration version: {spec.version}")
            seen_versions.add(spec.version)
        self._migrations: tuple[MigrationSpec, ...] = tuple(
            sorted(migrations, key=lambda spec: spec.version)
        )
        self._by_version: dict[int, MigrationSpec] = {
            spec.version: spec for spec in self._migrations
        }

    @property
    def migrations(self) -> tuple[MigrationSpec, ...]:
        """Return all known migrations sorted by ascending version."""
        return self._migrations

    def ensure_table(self, conn: sqlite3.Connection) -> None:
        """Create the ``schema_migrations`` metadata table if it does not exist."""
        conn.execute(_CREATE_TABLE_SQL)
        conn.commit()

    def get_applied(self, conn: sqlite3.Connection) -> dict[int, AppliedMigration]:
        """Return all applied migrations keyed by version."""
        self.ensure_table(conn)
        rows = conn.execute(
            "SELECT version, name, sha256, applied_at FROM schema_migrations ORDER BY version ASC"
        ).fetchall()
        return {
            int(row[0]): AppliedMigration(
                version=int(row[0]),
                name=str(row[1]),
                sha256=str(row[2]),
                applied_at=float(row[3]),
            )
            for row in rows
        }

    def validate(self, conn: sqlite3.Connection) -> list[MigrationSpec]:
        """Validate database state fail-closed and return pending migrations.

        Raises:
            MigrationError: If the DB has a higher version than known, an unknown
                applied version, a drifted name/SHA-256, or an out-of-order pending
                migration below the highest applied version.
        """
        applied = self.get_applied(conn)
        max_known = max(self._by_version, default=0)
        max_applied = max(applied, default=0)

        if max_applied > max_known:
            raise MigrationError(
                f"Database schema version {max_applied} is newer than "
                f"binary max known version {max_known}"
            )

        for version, record in applied.items():
            spec = self._by_version.get(version)
            if spec is None:
                raise MigrationError(
                    f"Applied migration version {version} ({record.name!r}) "
                    f"is missing from binary migration list"
                )
            if record.name != spec.name:
                raise MigrationError(
                    f"Migration version {version} name drift: "
                    f"db has {record.name!r}, binary has {spec.name!r}"
                )
            if record.sha256 != spec.sha256:
                raise MigrationError(
                    f"Migration version {version} ({spec.name!r}) SHA-256 drift: "
                    f"db has {record.sha256}, binary has {spec.sha256}"
                )

        pending: list[MigrationSpec] = []
        for spec in self._migrations:
            if spec.version in applied:
                continue
            if spec.version < max_applied:
                raise MigrationError(
                    f"Out-of-order pending migration version {spec.version} ({spec.name!r}) "
                    f"is less than max applied version {max_applied}"
                )
            pending.append(spec)
        return pending

    def apply(self, conn: sqlite3.Connection) -> list[int]:
        """Validate invariants and apply all pending migrations transactionally.

        Returns:
            List of migration version numbers applied in this call.
        """
        pending = self.validate(conn)
        applied_versions: list[int] = []
        for spec in pending:
            self._apply_single(conn, spec)
            applied_versions.append(spec.version)
        return applied_versions

    def _apply_single(self, conn: sqlite3.Connection, spec: MigrationSpec) -> None:
        statements = _split_sql_statements(spec.sql)
        if not statements:
            raise MigrationError(
                f"Migration version {spec.version} ({spec.name!r}) contains no SQL statements"
            )

        prev_isolation = conn.isolation_level
        conn.isolation_level = None
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                for stmt in statements:
                    conn.execute(stmt)
                conn.execute(
                    "INSERT INTO schema_migrations (version, name, sha256, applied_at) "
                    "VALUES (?, ?, ?, ?)",
                    (spec.version, spec.name, spec.sha256, time.time()),
                )
                conn.execute("COMMIT")
            except Exception as exc:
                conn.execute("ROLLBACK")
                raise MigrationError(
                    f"Failed to apply migration version {spec.version} ({spec.name!r}): {exc}"
                ) from exc
        finally:
            conn.isolation_level = prev_isolation


__all__ = [
    "AppliedMigration",
    "MigrationError",
    "MigrationRunner",
    "MigrationSpec",
]
