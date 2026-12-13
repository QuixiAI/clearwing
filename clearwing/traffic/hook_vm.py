"""Sandboxed Python AST tamper-hook interpreter and revision store."""

from __future__ import annotations

import ast
import base64
import copy
import hashlib
import hmac
import json
import operator
import re
import time
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

DEFAULT_MAX_STEPS = 100_000
DEFAULT_TIMEOUT_MS = 25.0
DEFAULT_MAX_OUTPUT_BYTES = 4 * 1024 * 1024  # 4 MiB
MAX_REVISIONS = 20


class HookValidationError(ValueError):
    """Raised when hook source fails static AST validation."""


class HookExecutionError(RuntimeError):
    """Raised when hook execution exceeds limits or fails at runtime."""


class _ReturnSignal(Exception):
    def __init__(self, value: Any) -> None:
        super().__init__()
        self.value = value


class _BreakSignal(Exception):
    pass


class _ContinueSignal(Exception):
    pass


@dataclass(frozen=True)
class HookResult:
    """Outcome of running or dry-running a tamper hook."""

    ok: bool
    message: dict[str, Any]
    steps: int
    elapsed_ms: float
    error: str | None = None
    rolled_back: bool = False


@dataclass(frozen=True)
class HookRevision:
    """A single stored revision of a tamper hook."""

    revision: int
    source: str
    created_at: float
    note: str = ""


class HookRevisionStore:
    """Bounded revision history (last 20 revisions) per named tamper hook."""

    def __init__(self, *, max_revisions: int = MAX_REVISIONS) -> None:
        self._max_revisions = max(1, max_revisions)
        self._revisions: dict[str, list[HookRevision]] = {}
        self._counters: dict[str, int] = {}

    def save(self, name: str, source: str, *, note: str = "") -> HookRevision:
        """Persist a new revision of *name*, evicting oldest beyond max_revisions."""
        rev_num = self._counters.get(name, 0) + 1
        self._counters[name] = rev_num
        rev = HookRevision(revision=rev_num, source=source, created_at=time.time(), note=note)
        history = self._revisions.setdefault(name, [])
        history.append(rev)
        if len(history) > self._max_revisions:
            del history[: len(history) - self._max_revisions]
        return rev

    def list_revisions(self, name: str) -> list[HookRevision]:
        return list(self._revisions.get(name, ()))

    def latest(self, name: str) -> HookRevision | None:
        history = self._revisions.get(name)
        return history[-1] if history else None

    def rollback(self, name: str, revision: int) -> HookRevision:
        """Restore an earlier revision by creating a new head revision with its source."""
        for rev in self._revisions.get(name, ()):
            if rev.revision == revision:
                return self.save(name, rev.source, note=f"rollback:{revision}")
        raise KeyError(f"Revision {revision} not found for hook {name!r}")


class _ModuleFacade:
    """Closed attribute facade exposing only explicitly allowlisted callables."""

    def __init__(self, name: str, members: dict[str, Any]) -> None:
        self._name = name
        self._members = dict(members)

    def get_member(self, attr: str) -> Any:
        if attr not in self._members:
            raise HookExecutionError(f"Disallowed attribute '{self._name}.{attr}'")
        return self._members[attr]


def _build_safe_modules() -> dict[str, _ModuleFacade]:
    urllib_parse_facade = _ModuleFacade(
        "urllib.parse",
        {
            "urlencode": urllib.parse.urlencode,
            "parse_qs": urllib.parse.parse_qs,
            "parse_qsl": urllib.parse.parse_qsl,
            "quote": urllib.parse.quote,
            "unquote": urllib.parse.unquote,
            "urlsplit": urllib.parse.urlsplit,
            "urlunsplit": urllib.parse.urlunsplit,
        },
    )
    return {
        "json": _ModuleFacade("json", {"loads": json.loads, "dumps": json.dumps}),
        "base64": _ModuleFacade(
            "base64",
            {
                "b64encode": base64.b64encode,
                "b64decode": base64.b64decode,
                "urlsafe_b64encode": base64.urlsafe_b64encode,
                "urlsafe_b64decode": base64.urlsafe_b64decode,
            },
        ),
        "re": _ModuleFacade(
            "re",
            {
                "search": re.search,
                "match": re.match,
                "findall": re.findall,
                "sub": re.sub,
                "split": re.split,
            },
        ),
        "hashlib": _ModuleFacade(
            "hashlib",
            {
                "sha256": hashlib.sha256,
                "sha1": hashlib.sha1,
                "md5": hashlib.md5,
                "sha512": hashlib.sha512,
            },
        ),
        "hmac": _ModuleFacade(
            "hmac",
            {
                "new": hmac.new,
                "compare_digest": hmac.compare_digest,
            },
        ),
        "urllib": _ModuleFacade("urllib", {"parse": urllib_parse_facade}),
    }


_SAFE_BUILTINS: dict[str, Any] = {
    "len": len,
    "str": str,
    "bytes": bytes,
    "int": int,
    "float": float,
    "bool": bool,
    "list": list,
    "dict": dict,
    "tuple": tuple,
    "set": set,
    "range": range,
    "enumerate": enumerate,
    "zip": zip,
    "sorted": sorted,
    "min": min,
    "max": max,
    "sum": sum,
    "abs": abs,
    "any": any,
    "all": all,
    "chr": chr,
    "ord": ord,
    "hex": hex,
}

_ALLOWED_TYPE_ATTRS: dict[type[Any], frozenset[str]] = {
    str: frozenset(
        {
            "encode",
            "lower",
            "upper",
            "strip",
            "lstrip",
            "rstrip",
            "replace",
            "split",
            "rsplit",
            "join",
            "startswith",
            "endswith",
            "find",
            "count",
            "isdigit",
            "isalpha",
            "isalnum",
        }
    ),
    bytes: frozenset(
        {
            "decode",
            "lower",
            "upper",
            "strip",
            "replace",
            "split",
            "join",
            "startswith",
            "endswith",
            "find",
            "hex",
        }
    ),
    dict: frozenset({"get", "keys", "values", "items", "pop", "update", "setdefault", "copy"}),
    list: frozenset({"append", "extend", "pop", "insert", "remove", "copy", "clear", "index"}),
    set: frozenset({"add", "discard", "remove", "union", "intersection", "difference"}),
    urllib.parse.SplitResult: frozenset({"scheme", "netloc", "path", "query", "fragment"}),
    re.Match: frozenset({"group", "groups", "groupdict", "start", "end", "span"}),
}

_HASH_ATTRS: frozenset[str] = frozenset({"update", "digest", "hexdigest"})

_ALLOWED_NODES: tuple[type[ast.AST], ...] = (
    ast.Module,
    ast.FunctionDef,
    ast.arguments,
    ast.arg,
    ast.Assign,
    ast.AugAssign,
    ast.If,
    ast.For,
    ast.While,
    ast.Expr,
    ast.Return,
    ast.Pass,
    ast.Break,
    ast.Continue,
    ast.Constant,
    ast.Name,
    ast.Load,
    ast.Store,
    ast.List,
    ast.Tuple,
    ast.Dict,
    ast.Set,
    ast.Subscript,
    ast.Slice,
    ast.Attribute,
    ast.Call,
    ast.keyword,
    ast.BinOp,
    ast.UnaryOp,
    ast.BoolOp,
    ast.Compare,
    ast.IfExp,
    ast.JoinedStr,
    ast.FormattedValue,
    ast.ListComp,
    ast.comprehension,
    ast.Add,
    ast.Sub,
    ast.Mult,
    ast.Div,
    ast.FloorDiv,
    ast.Mod,
    ast.BitAnd,
    ast.BitOr,
    ast.BitXor,
    ast.And,
    ast.Or,
    ast.Not,
    ast.UAdd,
    ast.USub,
    ast.Eq,
    ast.NotEq,
    ast.Lt,
    ast.LtE,
    ast.Gt,
    ast.GtE,
    ast.In,
    ast.NotIn,
    ast.Is,
    ast.IsNot,
)

_BIN_OPS: dict[type[ast.operator], Callable[[Any, Any], Any]] = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.BitAnd: operator.and_,
    ast.BitOr: operator.or_,
    ast.BitXor: operator.xor,
}

_CMP_OPS: dict[type[ast.cmpop], Callable[[Any, Any], bool]] = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
    ast.In: lambda a, b: a in b,
    ast.NotIn: lambda a, b: a not in b,
    ast.Is: operator.is_,
    ast.IsNot: operator.is_not,
}


def _is_dunder(name: str) -> bool:
    return name.startswith("__") or name.endswith("__")


def validate_hook_ast(source: str) -> ast.Module:
    """Parse and statically validate tamper hook source."""
    try:
        tree = ast.parse(source, mode="exec")
    except SyntaxError as exc:
        raise HookValidationError(f"Syntax error in hook: {exc}") from exc

    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            raise HookValidationError("Imports are forbidden in tamper hooks")
        if not isinstance(node, _ALLOWED_NODES):
            raise HookValidationError(f"Disallowed syntax node: {type(node).__name__}")
        if isinstance(node, ast.Name) and _is_dunder(node.id):
            raise HookValidationError(f"Disallowed dunder name: {node.id}")
        if isinstance(node, ast.Attribute) and _is_dunder(node.attr):
            raise HookValidationError(f"Disallowed dunder attribute: {node.attr}")
        if isinstance(node, ast.FunctionDef) and _is_dunder(node.name):
            raise HookValidationError(f"Disallowed dunder function: {node.name}")
        if isinstance(node, ast.arg) and _is_dunder(node.arg):
            raise HookValidationError(f"Disallowed dunder parameter: {node.arg}")
    return tree


def _estimate_output_bytes(obj: Any, *, depth: int = 0) -> int:
    if depth > 16:
        return 0
    if isinstance(obj, bytes):
        return len(obj)
    if isinstance(obj, str):
        return len(obj.encode("utf-8", errors="ignore"))
    if isinstance(obj, dict):
        return sum(
            _estimate_output_bytes(k, depth=depth + 1)
            + _estimate_output_bytes(v, depth=depth + 1)
            for k, v in obj.items()
        )
    if isinstance(obj, (list, tuple, set)):
        return sum(_estimate_output_bytes(item, depth=depth + 1) for item in obj)
    return 0


@dataclass
class _ExecState:
    max_steps: int
    deadline: float
    max_output_bytes: int
    steps: int = 0
    functions: dict[str, ast.FunctionDef] = field(default_factory=dict)

    def tick(self) -> None:
        self.steps += 1
        if self.steps > self.max_steps:
            raise HookExecutionError(f"Step limit exceeded ({self.max_steps})")
        if (self.steps & 0xFF) == 0 and time.monotonic() > self.deadline:
            raise HookExecutionError("Hook execution timed out")


class TamperHookVM:
    """Constrained Python AST interpreter for HTTP tamper hooks."""

    def __init__(
        self,
        *,
        max_steps: int = DEFAULT_MAX_STEPS,
        timeout_ms: float = DEFAULT_TIMEOUT_MS,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
        revisions: HookRevisionStore | None = None,
    ) -> None:
        self._max_steps = max_steps
        self._timeout_ms = timeout_ms
        self._max_output_bytes = max_output_bytes
        self._revisions = revisions if revisions is not None else HookRevisionStore()
        self._modules = _build_safe_modules()

    @property
    def revisions(self) -> HookRevisionStore:
        return self._revisions

    def validate(self, source: str) -> ast.Module:
        """Validate *source* without executing it."""
        return validate_hook_ast(source)

    def dry_run(
        self,
        source: str,
        sample_message: dict[str, Any],
        *,
        entrypoint: str | None = None,
    ) -> HookResult:
        """Validate and execute *source* on a copy of *sample_message*."""
        return self.execute(source, sample_message, entrypoint=entrypoint)

    def execute(
        self,
        source: str,
        message: dict[str, Any],
        *,
        entrypoint: str | None = None,
    ) -> HookResult:
        """Execute *source* against a deep copy of *message* with atomic rollback."""
        start = time.monotonic()
        original = copy.deepcopy(message)
        working = copy.deepcopy(message)
        state = _ExecState(
            max_steps=self._max_steps,
            deadline=start + (self._timeout_ms / 1000.0),
            max_output_bytes=self._max_output_bytes,
        )

        try:
            tree = validate_hook_ast(source)
            env: dict[str, Any] = dict(_SAFE_BUILTINS)
            env.update(self._modules)
            env["msg"] = working
            self._exec_block(tree.body, env, state)

            if entrypoint and entrypoint in state.functions:
                returned = self._call_user_func(state.functions[entrypoint], [working], env, state)
                if isinstance(returned, dict):
                    working = returned

            if time.monotonic() > state.deadline:
                raise HookExecutionError("Hook execution timed out")

            out_bytes = _estimate_output_bytes(working)
            if out_bytes > self._max_output_bytes:
                raise HookExecutionError(
                    f"Output size ({out_bytes} bytes) exceeds limit ({self._max_output_bytes})"
                )

            elapsed_ms = (time.monotonic() - start) * 1000.0
            return HookResult(
                ok=True,
                message=working,
                steps=state.steps,
                elapsed_ms=elapsed_ms,
                error=None,
                rolled_back=False,
            )
        except Exception as exc:
            elapsed_ms = (time.monotonic() - start) * 1000.0
            return HookResult(
                ok=False,
                message=original,
                steps=state.steps,
                elapsed_ms=elapsed_ms,
                error=str(exc),
                rolled_back=True,
            )

    def _exec_block(
        self, stmts: list[ast.stmt], env: dict[str, Any], state: _ExecState
    ) -> None:
        for stmt in stmts:
            self._exec_stmt(stmt, env, state)

    def _exec_stmt(self, stmt: ast.stmt, env: dict[str, Any], state: _ExecState) -> None:
        state.tick()
        if isinstance(stmt, ast.Pass):
            return
        if isinstance(stmt, ast.Break):
            raise _BreakSignal()
        if isinstance(stmt, ast.Continue):
            raise _ContinueSignal()
        if isinstance(stmt, ast.Return):
            val = self._eval_expr(stmt.value, env, state) if stmt.value is not None else None
            raise _ReturnSignal(val)
        if isinstance(stmt, ast.FunctionDef):
            state.functions[stmt.name] = stmt
            return
        if isinstance(stmt, ast.Expr):
            self._eval_expr(stmt.value, env, state)
            return
        if isinstance(stmt, ast.Assign):
            value = self._eval_expr(stmt.value, env, state)
            for target in stmt.targets:
                self._assign_target(target, value, env, state)
            return
        if isinstance(stmt, ast.AugAssign):
            self._exec_aug_assign(stmt, env, state)
            return
        if isinstance(stmt, ast.If):
            branch = stmt.body if self._eval_expr(stmt.test, env, state) else stmt.orelse
            self._exec_block(branch, env, state)
            return
        if isinstance(stmt, ast.For):
            self._exec_for(stmt, env, state)
            return
        if isinstance(stmt, ast.While):
            self._exec_while(stmt, env, state)
            return
        raise HookExecutionError(f"Unsupported statement: {type(stmt).__name__}")

    def _exec_aug_assign(
        self, stmt: ast.AugAssign, env: dict[str, Any], state: _ExecState
    ) -> None:
        op_fn = _BIN_OPS.get(type(stmt.op))
        if op_fn is None:
            raise HookExecutionError(f"Unsupported operator: {type(stmt.op).__name__}")
        current = self._eval_expr(stmt.target, env, state)
        rhs = self._eval_expr(stmt.value, env, state)
        self._assign_target(stmt.target, op_fn(current, rhs), env, state)

    def _exec_for(self, stmt: ast.For, env: dict[str, Any], state: _ExecState) -> None:
        iterable = self._eval_expr(stmt.iter, env, state)
        for item in iterable:
            state.tick()
            self._assign_target(stmt.target, item, env, state)
            try:
                self._exec_block(stmt.body, env, state)
            except _ContinueSignal:
                continue
            except _BreakSignal:
                break

    def _exec_while(self, stmt: ast.While, env: dict[str, Any], state: _ExecState) -> None:
        while self._eval_expr(stmt.test, env, state):
            state.tick()
            try:
                self._exec_block(stmt.body, env, state)
            except _ContinueSignal:
                continue
            except _BreakSignal:
                break

    def _assign_target(
        self, target: ast.expr, value: Any, env: dict[str, Any], state: _ExecState
    ) -> None:
        if isinstance(target, ast.Name):
            env[target.id] = value
            return
        if isinstance(target, ast.Subscript):
            container = self._eval_expr(target.value, env, state)
            key = self._eval_slice(target.slice, env, state)
            container[key] = value
            return
        if isinstance(target, (ast.Tuple, ast.List)):
            seq = list(value)
            if len(seq) != len(target.elts):
                raise HookExecutionError("Unpacking length mismatch")
            for elt, item in zip(target.elts, seq, strict=True):
                self._assign_target(elt, item, env, state)
            return
        raise HookExecutionError(f"Unsupported assignment target: {type(target).__name__}")

    def _eval_expr(self, expr: ast.expr, env: dict[str, Any], state: _ExecState) -> Any:
        state.tick()
        if isinstance(expr, ast.Constant):
            return expr.value
        if isinstance(expr, ast.Name):
            if expr.id in env:
                return env[expr.id]
            raise HookExecutionError(f"Undefined variable: {expr.id}")
        if isinstance(expr, ast.List):
            return [self._eval_expr(e, env, state) for e in expr.elts]
        if isinstance(expr, ast.Tuple):
            return tuple(self._eval_expr(e, env, state) for e in expr.elts)
        if isinstance(expr, ast.Set):
            return {self._eval_expr(e, env, state) for e in expr.elts}
        if isinstance(expr, ast.Dict):
            return {
                self._eval_expr(k, env, state): self._eval_expr(v, env, state)
                for k, v in zip(expr.keys, expr.values, strict=True)
                if k is not None
            }
        return self._eval_complex_expr(expr, env, state)

    def _eval_complex_expr(
        self, expr: ast.expr, env: dict[str, Any], state: _ExecState
    ) -> Any:
        if isinstance(expr, ast.Subscript):
            obj = self._eval_expr(expr.value, env, state)
            idx = self._eval_slice(expr.slice, env, state)
            return obj[idx]
        if isinstance(expr, ast.Attribute):
            obj = self._eval_expr(expr.value, env, state)
            return self._resolve_attribute(obj, expr.attr)
        if isinstance(expr, ast.Call):
            return self._eval_call(expr, env, state)
        if isinstance(expr, ast.BinOp):
            return self._eval_binop(expr, env, state)
        if isinstance(expr, ast.UnaryOp):
            return self._eval_unaryop(expr, env, state)
        if isinstance(expr, ast.BoolOp):
            return self._eval_boolop(expr, env, state)
        if isinstance(expr, ast.Compare):
            return self._eval_compare(expr, env, state)
        if isinstance(expr, ast.IfExp):
            cond = self._eval_expr(expr.test, env, state)
            return self._eval_expr(expr.body if cond else expr.orelse, env, state)
        if isinstance(expr, ast.JoinedStr):
            return "".join(str(self._eval_expr(v, env, state)) for v in expr.values)
        if isinstance(expr, ast.FormattedValue):
            return self._eval_expr(expr.value, env, state)
        if isinstance(expr, ast.ListComp):
            return self._eval_listcomp(expr, env, state)
        raise HookExecutionError(f"Unsupported expression: {type(expr).__name__}")

    def _eval_slice(self, node: ast.expr, env: dict[str, Any], state: _ExecState) -> Any:
        if isinstance(node, ast.Slice):
            lower = self._eval_expr(node.lower, env, state) if node.lower is not None else None
            upper = self._eval_expr(node.upper, env, state) if node.upper is not None else None
            step = self._eval_expr(node.step, env, state) if node.step is not None else None
            return slice(lower, upper, step)
        return self._eval_expr(node, env, state)

    def _resolve_attribute(self, obj: Any, attr: str) -> Any:
        if _is_dunder(attr):
            raise HookExecutionError(f"Disallowed dunder attribute: {attr}")
        if isinstance(obj, _ModuleFacade):
            return obj.get_member(attr)
        for allowed_type, allowed_attrs in _ALLOWED_TYPE_ATTRS.items():
            if isinstance(obj, allowed_type):
                if attr in allowed_attrs:
                    return getattr(obj, attr)
                raise HookExecutionError(
                    f"Disallowed attribute '{attr}' on {type(obj).__name__}"
                )
        if isinstance(obj, hmac.HMAC) or type(obj).__name__ in {"HASH", "blake2b", "blake2s"}:
            if attr in _HASH_ATTRS:
                return getattr(obj, attr)
        raise HookExecutionError(f"Disallowed attribute '{attr}' on {type(obj).__name__}")

    def _eval_call(self, expr: ast.Call, env: dict[str, Any], state: _ExecState) -> Any:
        args = [self._eval_expr(a, env, state) for a in expr.args]
        kwargs = {
            kw.arg: self._eval_expr(kw.value, env, state)
            for kw in expr.keywords
            if kw.arg is not None
        }
        if isinstance(expr.func, ast.Name) and expr.func.id in state.functions:
            return self._call_user_func(state.functions[expr.func.id], args, env, state)
        func = self._eval_expr(expr.func, env, state)
        if not callable(func):
            raise HookExecutionError("Attempted to call a non-callable object")
        return func(*args, **kwargs)

    def _call_user_func(
        self,
        func_def: ast.FunctionDef,
        args: list[Any],
        parent_env: dict[str, Any],
        state: _ExecState,
    ) -> Any:
        local_env = dict(parent_env)
        for param, val in zip(func_def.args.args, args, strict=False):
            local_env[param.arg] = val
        try:
            self._exec_block(func_def.body, local_env, state)
        except _ReturnSignal as sig:
            return sig.value
        return None

    def _eval_binop(self, expr: ast.BinOp, env: dict[str, Any], state: _ExecState) -> Any:
        op_fn = _BIN_OPS.get(type(expr.op))
        if op_fn is None:
            raise HookExecutionError(f"Unsupported binary operator: {type(expr.op).__name__}")
        lhs = self._eval_expr(expr.left, env, state)
        rhs = self._eval_expr(expr.right, env, state)
        if isinstance(expr.op, ast.Mult) and isinstance(lhs, (bytes, str, list, tuple)):
            if isinstance(rhs, int) and len(lhs) * max(0, rhs) > state.max_output_bytes:
                raise HookExecutionError("Sequence repetition exceeds max_output_bytes")
        return op_fn(lhs, rhs)

    def _eval_unaryop(self, expr: ast.UnaryOp, env: dict[str, Any], state: _ExecState) -> Any:
        val = self._eval_expr(expr.operand, env, state)
        if isinstance(expr.op, ast.Not):
            return not val
        if isinstance(expr.op, ast.USub):
            return -val
        if isinstance(expr.op, ast.UAdd):
            return +val
        raise HookExecutionError(f"Unsupported unary operator: {type(expr.op).__name__}")

    def _eval_boolop(self, expr: ast.BoolOp, env: dict[str, Any], state: _ExecState) -> Any:
        if isinstance(expr.op, ast.And):
            result: Any = True
            for val_node in expr.values:
                result = self._eval_expr(val_node, env, state)
                if not result:
                    return result
            return result
        result = False
        for val_node in expr.values:
            result = self._eval_expr(val_node, env, state)
            if result:
                return result
        return result

    def _eval_compare(self, expr: ast.Compare, env: dict[str, Any], state: _ExecState) -> bool:
        left = self._eval_expr(expr.left, env, state)
        for op, comp in zip(expr.ops, expr.comparators, strict=True):
            right = self._eval_expr(comp, env, state)
            op_fn = _CMP_OPS.get(type(op))
            if op_fn is None:
                raise HookExecutionError(f"Unsupported comparison: {type(op).__name__}")
            if not op_fn(left, right):
                return False
            left = right
        return True

    def _eval_listcomp(
        self, expr: ast.ListComp, env: dict[str, Any], state: _ExecState
    ) -> list[Any]:
        if len(expr.generators) != 1:
            raise HookExecutionError("Only single-generator list comprehensions are supported")
        gen = expr.generators[0]
        iterable = self._eval_expr(gen.iter, env, state)
        out: list[Any] = []
        comp_env = dict(env)
        for item in iterable:
            state.tick()
            self._assign_target(gen.target, item, comp_env, state)
            if all(self._eval_expr(cond, comp_env, state) for cond in gen.ifs):
                out.append(self._eval_expr(expr.elt, comp_env, state))
        return out
