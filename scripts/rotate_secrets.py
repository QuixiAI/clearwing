"""Atomic AES-256-GCM key rotation for sealed SQLite secret columns."""

from __future__ import annotations

import argparse
import os
import re
import secrets
import sqlite3
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from clearwing.data.database.secrets import (
    KEY_SIZE_BYTES,
    SecretBox,
    SecretDecryptionError,
    write_key_exclusive,
)

_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass(frozen=True)
class RotationResult:
    """Summary of an atomic SQLite secret key rotation."""

    rows_updated: int
    cells_rotated: int
    key_path: Path
    password_version: int | None


def _validate_identifier(name: str, kind: str) -> str:
    if not _IDENTIFIER_RE.match(name):
        raise ValueError(f"Invalid SQLite {kind} identifier: {name!r}")
    return name


def _normalize_targets(
    tables_and_columns: Mapping[str, Sequence[str]] | Sequence[tuple[str, Sequence[str]]],
) -> list[tuple[str, tuple[str, ...]]]:
    items = (
        list(tables_and_columns.items())
        if isinstance(tables_and_columns, Mapping)
        else list(tables_and_columns)
    )
    normalized: list[tuple[str, tuple[str, ...]]] = []
    for table, columns in items:
        safe_table = _validate_identifier(table, "table")
        safe_cols = tuple(_validate_identifier(col, "column") for col in columns)
        if not safe_cols:
            raise ValueError(f"No columns provided for table {safe_table!r}")
        normalized.append((safe_table, safe_cols))
    return normalized


def _load_existing_key(key_path: Path) -> bytes:
    if not key_path.exists():
        raise FileNotFoundError(f"Key file does not exist: {key_path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(key_path), flags)
    try:
        key = os.read(fd, KEY_SIZE_BYTES + 1)
    finally:
        os.close(fd)
    if len(key) != KEY_SIZE_BYTES:
        raise SecretDecryptionError(
            f"Invalid key length in {key_path}: expected {KEY_SIZE_BYTES} bytes, got {len(key)}"
        )
    return key


def _fsync_path_and_parent(path: Path) -> None:
    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

    try:
        dir_fd = os.open(str(path.parent), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _rotate_table_columns(
    conn: sqlite3.Connection,
    table: str,
    columns: tuple[str, ...],
    old_box: SecretBox,
    new_box: SecretBox,
) -> tuple[int, int]:
    select_cols = ", ".join(f'"{col}"' for col in columns)
    select_sql = f'SELECT rowid, {select_cols} FROM "{table}"'  # noqa: S608
    rows = conn.execute(select_sql).fetchall()

    rows_updated = 0
    cells_rotated = 0
    for row in rows:
        rowid = row[0]
        updates: list[tuple[str, str]] = []
        for idx, col in enumerate(columns):
            val = row[idx + 1]
            if SecretBox.is_sealed(val):
                aad = f"{table}.{col}"
                plaintext = old_box.open(val, aad=aad)
                updates.append((col, new_box.seal(plaintext, aad=aad)))
        if updates:
            set_clause = ", ".join(f'"{col}" = ?' for col, _ in updates)
            params: list[object] = [new_val for _, new_val in updates]
            params.append(rowid)
            update_sql = f'UPDATE "{table}" SET {set_clause} WHERE rowid = ?'  # noqa: S608
            conn.execute(update_sql, params)
            rows_updated += 1
            cells_rotated += len(updates)
    return rows_updated, cells_rotated


def _bump_password_version(conn: sqlite3.Connection, table: str) -> int | None:
    safe_table = _validate_identifier(table, "table")
    update_sql = (
        f'UPDATE "{safe_table}" SET password_version = password_version + 1'  # noqa: S608
    )
    conn.execute(update_sql)
    query_sql = f'SELECT MAX(password_version) FROM "{safe_table}"'  # noqa: S608
    row = conn.execute(query_sql).fetchone()
    if row is None or row[0] is None:
        return None
    return int(row[0])


def rotate_sqlite_secrets(
    db_path: Path | str,
    old_key_path: Path | str,
    tables_and_columns: Mapping[str, Sequence[str]] | Sequence[tuple[str, Sequence[str]]],
    *,
    password_version_table: str | None = None,
) -> RotationResult:
    """Atomically rotate the AES-256-GCM key for all sealed ``enc:v1:*`` columns.

    1. Stages a brand-new ``0o600`` 32-byte key file alongside ``old_key_path``.
    2. Decrypts every ``enc:v1:*`` value with the old key and re-seals it with the
       new key (and optionally bumps ``password_version``) inside a single SQLite
       transaction.
    3. Atomically replaces ``old_key_path`` with the staged key via ``os.replace``
       and ``os.fsync``s both the key file and parent directory.
    """
    db_file = Path(db_path)
    key_file = Path(old_key_path)
    targets = _normalize_targets(tables_and_columns)
    if password_version_table is not None:
        _validate_identifier(password_version_table, "table")

    old_key = _load_existing_key(key_file)
    old_box = SecretBox(old_key)

    new_key = os.urandom(KEY_SIZE_BYTES)
    new_box = SecretBox(new_key)

    staged_key_path = key_file.parent / (
        f".{key_file.name}.staged.{os.getpid()}.{secrets.token_hex(6)}"
    )
    write_key_exclusive(staged_key_path, new_key)

    total_rows = 0
    total_cells = 0
    new_password_version: int | None = None

    conn = sqlite3.connect(str(db_file), isolation_level=None)
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            for table, columns in targets:
                r_upd, c_rot = _rotate_table_columns(conn, table, columns, old_box, new_box)
                total_rows += r_upd
                total_cells += c_rot

            if password_version_table is not None:
                new_password_version = _bump_password_version(conn, password_version_table)

            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            staged_key_path.unlink(missing_ok=True)
            raise
    finally:
        conn.close()

    os.replace(str(staged_key_path), str(key_file))
    _fsync_path_and_parent(key_file)

    return RotationResult(
        rows_updated=total_rows,
        cells_rotated=total_cells,
        key_path=key_file,
        password_version=new_password_version,
    )


def _parse_table_column_arg(spec: str) -> tuple[str, tuple[str, ...]]:
    if ":" not in spec:
        raise argparse.ArgumentTypeError(
            f"Expected TABLE:COL1,COL2 format, got {spec!r}"
        )
    table, cols_raw = spec.split(":", 1)
    cols = tuple(c.strip() for c in cols_raw.split(",") if c.strip())
    if not table.strip() or not cols:
        raise argparse.ArgumentTypeError(
            f"Expected non-empty TABLE:COL1,COL2 format, got {spec!r}"
        )
    return table.strip(), cols


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for atomic SQLite secret key rotation."""
    parser = argparse.ArgumentParser(
        description="Atomically rotate AES-256-GCM sealed secret columns in a SQLite database."
    )
    parser.add_argument("--db", required=True, help="Path to SQLite database file.")
    parser.add_argument("--key", required=True, help="Path to existing 32-byte key file.")
    parser.add_argument(
        "--target",
        action="append",
        required=True,
        type=_parse_table_column_arg,
        help="Table and columns to rotate in TABLE:COL1,COL2 format (repeatable).",
    )
    parser.add_argument(
        "--password-version-table",
        default=None,
        help="Optional table whose password_version column is incremented in the same transaction.",
    )
    args = parser.parse_args(argv)
    result = rotate_sqlite_secrets(
        db_path=args.db,
        old_key_path=args.key,
        tables_and_columns=args.target,
        password_version_table=args.password_version_table,
    )
    print(
        f"Rotated {result.cells_rotated} cell(s) across {result.rows_updated} row(s); "
        f"key replaced at {result.key_path}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
