"""Safe Asset DSL tokenizer, recursive-descent AST parser, and parameterized SQL compiler."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

STRING_COLUMNS: frozenset[str] = frozenset({"host", "domain", "ip", "title", "url", "service"})
ARRAY_COLUMNS: frozenset[str] = frozenset({"technologies", "tags"})
NUMERIC_COLUMNS: frozenset[str] = frozenset({"port", "status_code"})
ALL_COLUMNS: frozenset[str] = STRING_COLUMNS | ARRAY_COLUMNS | NUMERIC_COLUMNS
FULLTEXT_COLUMNS: tuple[str, ...] = (
    "host",
    "domain",
    "ip",
    "title",
    "url",
    "service",
    "technologies",
    "tags",
)

_EQUALITY_OPS: frozenset[str] = frozenset({"=", "==", "!="})
_NUMERIC_OPS: frozenset[str] = frozenset({"=", "==", "!=", ">", ">=", "<", "<="})
_WORD_EXTRA_CHARS: frozenset[str] = frozenset("._-:/@+*?%")


class AssetDSLError(ValueError):
    """Raised when an Asset DSL query has invalid syntax, unknown fields, or unsafe input."""


@dataclass(frozen=True)
class CompiledQuery:
    """Parameterized SQLite WHERE clause compiled from an Asset DSL expression."""

    where_sql: str
    params: list[Any]


@dataclass(frozen=True)
class _Token:
    kind: str  # LPAREN, RPAREN, OP, AND, OR, STRING, WORD, EOF
    value: str
    pos: int


# --- AST Nodes ---


class Expr:
    """Base class for Asset DSL AST nodes."""


@dataclass(frozen=True)
class AndExpr(Expr):
    left: Expr
    right: Expr


@dataclass(frozen=True)
class OrExpr(Expr):
    left: Expr
    right: Expr


@dataclass(frozen=True)
class ComparisonExpr(Expr):
    field: str
    op: str
    value: str


@dataclass(frozen=True)
class FullTextExpr(Expr):
    term: str


# --- Tokenizer ---


def _read_quoted_string(text: str, start: int) -> tuple[_Token, int]:
    quote = text[start]
    pos = start + 1
    n = len(text)
    chars: list[str] = []
    while pos < n:
        ch = text[pos]
        if ch == "\\":
            if pos + 1 >= n:
                raise AssetDSLError(f"Unterminated escape sequence at position {pos}")
            nxt = text[pos + 1]
            if nxt in (quote, "\\"):
                chars.append(nxt)
            else:
                chars.append("\\")
                chars.append(nxt)
            pos += 2
            continue
        if ch == quote:
            return _Token("STRING", "".join(chars), start), pos + 1
        chars.append(ch)
        pos += 1
    raise AssetDSLError(f"Unterminated quoted string starting at position {start}")


def _read_operator(text: str, pos: int) -> tuple[_Token, int]:
    two = text[pos : pos + 2]
    if two in ("==", "!=", ">=", "<="):
        return _Token("OP", two, pos), pos + 2
    ch = text[pos]
    if ch in ("=", ">", "<"):
        return _Token("OP", ch, pos), pos + 1
    raise AssetDSLError(f"Unexpected operator character {ch!r} at position {pos}")


def _read_word(text: str, start: int) -> tuple[_Token, int]:
    pos = start
    n = len(text)
    while pos < n:
        ch = text[pos]
        if ch.isalnum() or ch in _WORD_EXTRA_CHARS:
            if ch == "-" and pos + 1 < n and text[pos + 1] == "-":
                raise AssetDSLError(f"SQL comment '--' is not allowed at position {pos}")
            if ch == "/" and pos + 1 < n and text[pos + 1] == "*":
                raise AssetDSLError(f"SQL comment '/*' is not allowed at position {pos}")
            if ch == "*" and pos + 1 < n and text[pos + 1] == "/":
                raise AssetDSLError(f"SQL comment '*/' is not allowed at position {pos}")
            pos += 1
            continue
        break
    word = text[start:pos]
    upper = word.upper()
    if upper == "AND":
        return _Token("AND", word, start), pos
    if upper == "OR":
        return _Token("OR", word, start), pos
    return _Token("WORD", word, start), pos


def _tokenize(text: str) -> list[_Token]:
    tokens: list[_Token] = []
    pos = 0
    n = len(text)
    while pos < n:
        ch = text[pos]
        if ch.isspace():
            pos += 1
            continue
        if ch == "(":
            tokens.append(_Token("LPAREN", ch, pos))
            pos += 1
            continue
        if ch == ")":
            tokens.append(_Token("RPAREN", ch, pos))
            pos += 1
            continue
        if ch in ("'", '"'):
            tok, pos = _read_quoted_string(text, pos)
            tokens.append(tok)
            continue
        if ch in ("=", "!", ">", "<"):
            tok, pos = _read_operator(text, pos)
            tokens.append(tok)
            continue
        if ch.isalnum() or ch in _WORD_EXTRA_CHARS:
            tok, pos = _read_word(text, pos)
            tokens.append(tok)
            continue
        raise AssetDSLError(f"Unexpected character {ch!r} at position {pos}")
    tokens.append(_Token("EOF", "", n))
    return tokens


# --- Recursive-Descent Parser ---


class _Parser:
    def __init__(self, tokens: list[_Token]) -> None:
        self._tokens = tokens
        self._idx = 0

    def _peek(self, offset: int = 0) -> _Token:
        idx = self._idx + offset
        if idx >= len(self._tokens):
            return self._tokens[-1]
        return self._tokens[idx]

    def _advance(self) -> _Token:
        tok = self._tokens[self._idx]
        if tok.kind != "EOF":
            self._idx += 1
        return tok

    def parse(self) -> Expr:
        if self._peek().kind == "EOF":
            raise AssetDSLError("Query must not be empty")
        expr = self._parse_or()
        if self._peek().kind != "EOF":
            tok = self._peek()
            raise AssetDSLError(
                f"Unexpected token {tok.value!r} at position {tok.pos}"
            )
        return expr

    def _parse_or(self) -> Expr:
        left = self._parse_and()
        while self._peek().kind == "OR":
            self._advance()
            right = self._parse_and()
            left = OrExpr(left, right)
        return left

    def _parse_and(self) -> Expr:
        left = self._parse_primary()
        while self._peek().kind == "AND":
            self._advance()
            right = self._parse_primary()
            left = AndExpr(left, right)
        return left

    def _parse_primary(self) -> Expr:
        tok = self._peek()
        if tok.kind == "LPAREN":
            self._advance()
            inner = self._parse_or()
            if self._peek().kind != "RPAREN":
                raise AssetDSLError(
                    f"Expected closing ')' for '(' at position {tok.pos}"
                )
            self._advance()
            return inner

        if tok.kind == "WORD" and self._peek(1).kind == "OP":
            return self._parse_comparison()

        if tok.kind in ("WORD", "STRING"):
            self._advance()
            if not tok.value:
                raise AssetDSLError(f"Empty full-text token at position {tok.pos}")
            return FullTextExpr(tok.value)

        raise AssetDSLError(
            f"Unexpected token {tok.value or tok.kind!r} at position {tok.pos}"
        )

    def _parse_comparison(self) -> ComparisonExpr:
        field_tok = self._advance()
        op_tok = self._advance()
        val_tok = self._peek()
        if val_tok.kind not in ("WORD", "STRING", "AND", "OR"):
            raise AssetDSLError(
                f"Expected value after operator {op_tok.value!r} at position {op_tok.pos}"
            )
        self._advance()
        return ComparisonExpr(
            field=field_tok.value.lower(),
            op=op_tok.value,
            value=val_tok.value,
        )


# --- SQL Compiler ---


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _compile_comparison(node: ComparisonExpr, params: list[Any]) -> str:
    field = node.field
    if field not in ALL_COLUMNS:
        raise AssetDSLError(f"Unknown or disallowed field: {field!r}")

    sql_op = "=" if node.op == "==" else node.op

    if field in NUMERIC_COLUMNS:
        if node.op not in _NUMERIC_OPS:
            raise AssetDSLError(f"Unsupported operator {node.op!r} for numeric field {field!r}")
        try:
            num_val = int(node.value)
        except ValueError as exc:
            raise AssetDSLError(
                f"Numeric field {field!r} requires an integer value, got {node.value!r}"
            ) from exc
        params.append(num_val)
        return f"{field} {sql_op} ?"

    if node.op not in _EQUALITY_OPS:
        raise AssetDSLError(
            f"Operator {node.op!r} is not supported for field {field!r}"
        )

    if field in STRING_COLUMNS:
        params.append(node.value)
        return f"{field} {sql_op} ?"

    # Array / JSON-text column (technologies, tags — strictly allowlisted above)
    like_pattern = f"%{_escape_like(node.value)}%"
    params.append(node.value)
    params.append(like_pattern)
    match_expr = (
        f"(CASE WHEN json_valid({field}) AND json_type({field}) = 'array' "  # noqa: S608
        f"THEN EXISTS (SELECT 1 FROM json_each({field}) "
        f"WHERE LOWER(CAST(value AS TEXT)) = LOWER(?)) "
        f"ELSE LOWER(COALESCE({field}, '')) LIKE LOWER(?) ESCAPE '\\' END)"
    )
    if sql_op == "!=":
        return f"(NOT {match_expr})"
    return match_expr


def _compile_fulltext(node: FullTextExpr, params: list[Any]) -> str:
    pattern = f"%{_escape_like(node.term)}%"
    clauses: list[str] = []
    for col in FULLTEXT_COLUMNS:
        clauses.append(f"LOWER(COALESCE({col}, '')) LIKE LOWER(?) ESCAPE '\\'")
        params.append(pattern)
    return "(" + " OR ".join(clauses) + ")"


def _compile_node(node: Expr, params: list[Any]) -> str:
    if isinstance(node, AndExpr):
        left_sql = _compile_node(node.left, params)
        right_sql = _compile_node(node.right, params)
        return f"({left_sql} AND {right_sql})"
    if isinstance(node, OrExpr):
        left_sql = _compile_node(node.left, params)
        right_sql = _compile_node(node.right, params)
        return f"({left_sql} OR {right_sql})"
    if isinstance(node, ComparisonExpr):
        return _compile_comparison(node, params)
    if isinstance(node, FullTextExpr):
        return _compile_fulltext(node, params)
    raise AssetDSLError(f"Unsupported AST node: {type(node).__name__}")


def parse_asset_query(query: str) -> Expr:
    """Tokenize and parse an Asset DSL query string into an AST."""
    if not isinstance(query, str):
        raise AssetDSLError("Query must be a string")
    tokens = _tokenize(query)
    return _Parser(tokens).parse()


def compile_asset_query(query: str) -> CompiledQuery:
    """Parse and compile an Asset DSL query into a parameterized SQLite WHERE clause."""
    ast = parse_asset_query(query)
    params: list[Any] = []
    where_sql = _compile_node(ast, params)
    return CompiledQuery(where_sql=where_sql, params=params)


class AssetDSLCompiler:
    """Stateless compiler for Asset DSL queries."""

    def parse(self, query: str) -> Expr:
        """Parse ``query`` into an AST."""
        return parse_asset_query(query)

    def compile(self, query: str) -> CompiledQuery:
        """Compile ``query`` into a parameterized :class:`CompiledQuery`."""
        return compile_asset_query(query)


__all__ = [
    "ALL_COLUMNS",
    "ARRAY_COLUMNS",
    "AndExpr",
    "AssetDSLCompiler",
    "AssetDSLError",
    "ComparisonExpr",
    "CompiledQuery",
    "Expr",
    "FULLTEXT_COLUMNS",
    "FullTextExpr",
    "NUMERIC_COLUMNS",
    "OrExpr",
    "STRING_COLUMNS",
    "compile_asset_query",
    "parse_asset_query",
]
