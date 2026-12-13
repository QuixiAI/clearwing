"""Safe, parameterized Asset DSL compiler and executor for ``AssetStore``."""

from __future__ import annotations

import json
import shlex
from dataclasses import dataclass
from typing import Any

from clearwing.asm.assets import AssetStore

MAX_QUERY_LENGTH = 512
MAX_QUERY_CLAUSES = 20

ALLOWED_ASSET_FIELDS: dict[str, str] = {
    "id": "id",
    "scope": "scope",
    "type": "asset_type",
    "asset_type": "asset_type",
    "value": "value",
    "parent_id": "parent_id",
    "source": "source",
    "status": "status",
}


class AssetQueryError(ValueError):
    """Raised when an Asset DSL query has invalid syntax or disallowed fields."""


@dataclass(frozen=True)
class CompiledAssetQuery:
    """Parameterized SQLite WHERE clause compiled from an Asset DSL query."""

    where_sql: str
    params: tuple[str, ...]
    clause_count: int


def _compile_predicate(
    field_name: str,
    raw_value: str,
    *,
    negated: bool,
) -> tuple[str, str]:
    col = ALLOWED_ASSET_FIELDS.get(field_name.lower())
    if col is None:
        allowed = ", ".join(sorted(ALLOWED_ASSET_FIELDS))
        raise AssetQueryError(
            f"Unknown Asset DSL field {field_name!r}; allowed fields: {allowed}"
        )
    if not raw_value:
        raise AssetQueryError(f"Empty value for Asset DSL field {field_name!r}")

    if "*" in raw_value:
        escaped = raw_value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like_pattern = escaped.replace("*", "%")
        op = "NOT LIKE" if negated else "LIKE"
        return f"{col} {op} ? ESCAPE '\\'", like_pattern

    op = "!=" if negated else "="
    return f"{col} {op} ?", raw_value


def _compile_term(token: str) -> tuple[str, str]:
    negated = False
    working = token
    if working.startswith("-") and len(working) > 1:
        negated = True
        working = working[1:]

    if "!=" in working:
        field_part, value_part = working.split("!=", 1)
        return _compile_predicate(field_part, value_part, negated=not negated)
    if ":" in working:
        field_part, value_part = working.split(":", 1)
        return _compile_predicate(field_part, value_part, negated=negated)

    escaped = working.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    op = "NOT LIKE" if negated else "LIKE"
    return f"value {op} ? ESCAPE '\\'", f"%{escaped}%"


def compile_asset_dsl(query: str, *, scope: str | None = None) -> CompiledAssetQuery:
    """Validate and compile an Asset DSL query into a parameterized SQLite WHERE clause."""
    if not isinstance(query, str):
        raise AssetQueryError("Query must be a string")
    stripped = query.strip()
    if len(stripped) > MAX_QUERY_LENGTH:
        raise AssetQueryError(f"Query exceeds maximum length of {MAX_QUERY_LENGTH} characters")

    if not stripped:
        if scope:
            return CompiledAssetQuery(where_sql="scope = ?", params=(scope,), clause_count=1)
        return CompiledAssetQuery(where_sql="1 = 1", params=(), clause_count=0)

    try:
        tokens = shlex.split(stripped)
    except ValueError as exc:
        raise AssetQueryError(f"Invalid Asset DSL quoting: {exc}") from exc

    sql_parts: list[str] = []
    params: list[str] = []
    clause_count = 0
    expect_operand = True

    for token in tokens:
        upper = token.upper()
        if upper in {"AND", "OR"}:
            if expect_operand:
                raise AssetQueryError(f"Unexpected operator {upper!r} in Asset DSL query")
            sql_parts.append(upper)
            expect_operand = True
            continue

        if not expect_operand:
            sql_parts.append("AND")

        clause_count += 1
        if clause_count > MAX_QUERY_CLAUSES:
            raise AssetQueryError(
                f"Asset DSL query exceeds maximum of {MAX_QUERY_CLAUSES} clauses"
            )

        clause_sql, bind_val = _compile_term(token)
        sql_parts.append(clause_sql)
        params.append(bind_val)
        expect_operand = False

    if expect_operand:
        raise AssetQueryError("Asset DSL query cannot end with a boolean operator")

    expr = " ".join(sql_parts)
    if scope:
        expr = f"(scope = ?) AND ({expr})"
        params.insert(0, scope)

    return CompiledAssetQuery(
        where_sql=expr,
        params=tuple(params),
        clause_count=clause_count,
    )


def execute_asset_search(
    store: AssetStore,
    query: str,
    *,
    scope: str | None = None,
    limit: int = 200,
) -> tuple[CompiledAssetQuery, list[dict[str, Any]]]:
    """Compile an Asset DSL query and execute it safely against ``AssetStore``."""
    compiled = compile_asset_dsl(query, scope=scope)
    bounded_limit = max(1, min(int(limit), 1000))
    select_prefix = (
        "SELECT id, scope, asset_type, value, parent_id, source, metadata_json, "
        "first_seen, last_seen, status FROM assets WHERE "
    )
    sql = select_prefix + compiled.where_sql + " ORDER BY last_seen DESC LIMIT ?"  # noqa: S608
    rows = store._conn.execute(sql, (*compiled.params, bounded_limit)).fetchall()
    results: list[dict[str, Any]] = []
    for row in rows:
        meta_raw = row["metadata_json"]
        metadata = json.loads(meta_raw) if meta_raw else {}
        results.append(
            {
                "id": str(row["id"]),
                "scope": str(row["scope"]),
                "asset_type": str(row["asset_type"]),
                "value": str(row["value"]),
                "parent_id": row["parent_id"],
                "source": str(row["source"] or ""),
                "metadata": metadata,
                "first_seen": row["first_seen"],
                "last_seen": row["last_seen"],
                "status": str(row["status"]),
            }
        )
    return compiled, results


__all__ = [
    "ALLOWED_ASSET_FIELDS",
    "AssetQueryError",
    "CompiledAssetQuery",
    "MAX_QUERY_CLAUSES",
    "MAX_QUERY_LENGTH",
    "compile_asset_dsl",
    "execute_asset_search",
]
