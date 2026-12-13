"""Pure-Python shell AST/argv matcher and always-allow denylist."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum


class ArgvMatchState(str, Enum):
    """Outcome of matching a shell command against an argv prefix."""

    NO_MATCH = "no_match"
    POSSIBLE = "possible"
    MATCHED = "matched"


ALWAYS_ALLOW_DENYLIST: frozenset[str] = frozenset(
    {
        # Interpreters
        "python",
        "bash",
        "sh",
        "zsh",
        "dash",
        "node",
        "ruby",
        "perl",
        "php",
        "lua",
        "pwsh",
        # Launchers
        "env",
        "sudo",
        "su",
        "xargs",
        "find",
        "ssh",
        "nohup",
        "timeout",
        "stdbuf",
        # Package managers
        "pip",
        "npm",
        "npx",
        "yarn",
        "pnpm",
        "cargo",
        "go",
        "apt",
        "apt-get",
        "yum",
        "dnf",
        "brew",
        "apk",
        # VCS / container / orchestration
        "git",
        "docker",
        "podman",
        "kubectl",
        # Code-exec / network / scanners
        "sqlmap",
        "nmap",
        "ffuf",
        "curl",
        "wget",
    }
)

_VERSIONABLE_STEMS: frozenset[str] = frozenset(
    {
        "python",
        "perl",
        "node",
        "ruby",
        "php",
        "lua",
        "pwsh",
        "bash",
        "zsh",
        "dash",
        "sh",
        "pip",
        "go",
        "gcc",
        "g++",
        "clang",
        "java",
        "dotnet",
        "psql",
    }
)

_WRAPPERS: frozenset[str] = frozenset(
    {
        "env",
        "sudo",
        "su",
        "xargs",
        "nohup",
        "timeout",
        "stdbuf",
        "nice",
        "command",
        "exec",
        "eval",
        "builtin",
        "time",
    }
)

_SHELL_INTERPRETERS: frozenset[str] = frozenset({"bash", "sh", "zsh", "dash", "ksh", "ash"})

_CONTROL_KEYWORDS: frozenset[str] = frozenset(
    {
        "if",
        "then",
        "elif",
        "else",
        "fi",
        "for",
        "while",
        "until",
        "do",
        "done",
        "case",
        "esac",
        "in",
        "!",
        "{",
        "}",
    }
)

_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_DOTTED_VERSION_RE = re.compile(r"^([a-z][a-z0-9_+-]*?)-?\d+\.\d+(?:\.\d+)*$")
_INT_VERSION_RE = re.compile(r"^([a-z][a-z_+-]*?)-?\d+$")

_REDIRECT_OPS: frozenset[str] = frozenset(
    {">", ">>", "<", "<<", "<<-", "<<<", ">&", "<&", "<>", ">|"}
)
_SEPARATOR_OPS: frozenset[str] = frozenset({"|", "|&", "&&", "||", ";", ";;", "&", "\n"})
_GROUP_OPS: frozenset[str] = frozenset({"(", ")"})


def normalize_command_name(cmd: str) -> str:
    """Normalize a command name by stripping path, known extensions, and version suffixes."""
    name = cmd.strip().rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    for ext in (".exe", ".py", ".sh"):
        if name.endswith(ext) and len(name) > len(ext):
            name = name[: -len(ext)]
            break

    dotted = _DOTTED_VERSION_RE.match(name)
    if dotted:
        return dotted.group(1)

    int_ver = _INT_VERSION_RE.match(name)
    if int_ver and int_ver.group(1) in _VERSIONABLE_STEMS:
        return int_ver.group(1)

    return name


def is_always_allow_forbidden(prefix: Sequence[str]) -> bool:
    """Return True if the command prefix must never receive a persistent allow rule."""
    if not prefix or not prefix[0].strip():
        return True
    return normalize_command_name(prefix[0]) in ALWAYS_ALLOW_DENYLIST


@dataclass(frozen=True)
class _Token:
    kind: str  # "word", "op", "heredoc_body"
    value: str
    dynamic: bool = False
    substitutions: tuple[str, ...] = ()


class _StepBudget:
    """Tracks lexer/evaluator step budget to prevent algorithmic DoS."""

    def __init__(self, max_steps: int) -> None:
        self.remaining = max_steps
        self.exhausted = False

    def tick(self, count: int = 1) -> bool:
        self.remaining -= count
        if self.remaining <= 0:
            self.exhausted = True
            return False
        return True


class _LexError(Exception):
    """Raised on malformed shell syntax or budget exhaustion."""


def _read_dollar_subst(src: str, pos: int, budget: _StepBudget) -> tuple[str, int]:
    """Read a balanced $(...) command substitution starting at the '(' index."""
    depth = 1
    i = pos + 1
    n = len(src)
    in_single = False
    in_double = False
    while i < n:
        if not budget.tick():
            raise _LexError("step_limit")
        ch = src[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if in_double:
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return src[pos + 1 : i], i + 1
        i += 1
    raise _LexError("unterminated_subst")


def _read_backtick_subst(src: str, pos: int, budget: _StepBudget) -> tuple[str, int]:
    """Read a `...` command substitution starting at the opening backtick."""
    i = pos + 1
    n = len(src)
    buf: list[str] = []
    while i < n:
        if not budget.tick():
            raise _LexError("step_limit")
        ch = src[i]
        if ch == "\\" and i + 1 < n:
            buf.append(src[i + 1])
            i += 2
            continue
        if ch == "`":
            return "".join(buf), i + 1
        buf.append(ch)
        i += 1
    raise _LexError("unterminated_backtick")


def _read_double_quoted(
    src: str,
    pos: int,
    budget: _StepBudget,
    substs: list[str],
) -> tuple[str, int, bool]:
    """Read a double-quoted string starting at the opening quote."""
    i = pos + 1
    n = len(src)
    buf: list[str] = []
    dynamic = False
    while i < n:
        if not budget.tick():
            raise _LexError("step_limit")
        ch = src[i]
        if ch == "\\" and i + 1 < n:
            nxt = src[i + 1]
            if nxt in ('"', "\\", "$", "`", "\n"):
                buf.append(nxt)
            else:
                buf.append(ch)
                buf.append(nxt)
            i += 2
            continue
        if ch == '"':
            return "".join(buf), i + 1, dynamic
        if ch == "$" and i + 1 < n:
            dynamic = True
            if src[i + 1] == "(":
                inner, i = _read_dollar_subst(src, i + 1, budget)
                substs.append(inner)
                buf.append(f"$({inner})")
                continue
        if ch == "`":
            dynamic = True
            inner, i = _read_backtick_subst(src, i, budget)
            substs.append(inner)
            buf.append(f"`{inner}`")
            continue
        buf.append(ch)
        i += 1
    raise _LexError("unterminated_double_quote")


def _read_single_quoted(src: str, pos: int, budget: _StepBudget) -> tuple[str, int]:
    """Read a single-quoted string starting at the opening quote."""
    i = pos + 1
    n = len(src)
    while i < n:
        if not budget.tick():
            raise _LexError("step_limit")
        if src[i] == "'":
            return src[pos + 1 : i], i + 1
        i += 1
    raise _LexError("unterminated_single_quote")


def _read_operator(src: str, pos: int) -> tuple[str, int] | None:
    """Match a shell operator at pos, returning (op, next_pos) or None."""
    three = src[pos : pos + 3]
    if three in ("<<-", "<<<"):
        return three, pos + 3
    two = src[pos : pos + 2]
    if two in ("&&", "||", "|&", ";;", ">>", "<<", ">&", "<&", "<>", ">|"):
        return two, pos + 2
    one = src[pos]
    if one in ("|", ";", "&", "(", ")", ">", "<", "\n"):
        return one, pos + 1
    return None


def _is_fd_redirect(src: str, pos: int) -> tuple[str, int] | None:
    """Match numeric file-descriptor redirect prefix like 2>, 2>&1, 1>>."""
    if not src[pos].isdigit():
        return None
    j = pos
    while j < len(src) and src[j].isdigit():
        j += 1
    if j < len(src) and src[j] in (">", "<"):
        op_match = _read_operator(src, j)
        if op_match is not None:
            return op_match[0], op_match[1]
    return None


def _consume_heredocs(
    src: str,
    pos: int,
    pending: list[tuple[str, bool]],
    tokens: list[_Token],
    budget: _StepBudget,
) -> int:
    """Consume pending heredoc bodies following a newline."""
    n = len(src)
    for delim, strip_tabs in pending:
        lines: list[str] = []
        found = False
        while pos < n:
            if not budget.tick():
                raise _LexError("step_limit")
            nl = src.find("\n", pos)
            if nl == -1:
                line = src[pos:]
                pos = n
            else:
                line = src[pos:nl]
                pos = nl + 1
            candidate = line.lstrip("\t") if strip_tabs else line
            if candidate == delim:
                found = True
                break
            lines.append(line)
        if not found and delim:
            raise _LexError("unterminated_heredoc")
        tokens.append(_Token(kind="heredoc_body", value="\n".join(lines)))
    pending.clear()
    return pos


def _read_word(src: str, pos: int, budget: _StepBudget) -> tuple[_Token, int]:
    """Read a single shell word token starting at pos."""
    n = len(src)
    buf: list[str] = []
    substs: list[str] = []
    dynamic = False
    i = pos

    while i < n:
        if not budget.tick():
            raise _LexError("step_limit")
        ch = src[i]
        if ch in (" ", "\t", "\r") or _read_operator(src, i) is not None:
            break
        if ch == "'":
            seg, i = _read_single_quoted(src, i, budget)
            buf.append(seg)
        elif ch == '"':
            seg, i, is_dyn = _read_double_quoted(src, i, budget, substs)
            buf.append(seg)
            dynamic = dynamic or is_dyn
        elif ch == "\\" and i + 1 < n:
            buf.append(src[i + 1])
            i += 2
        elif ch == "$" and i + 1 < n:
            nxt = src[i + 1]
            if nxt == "'":
                seg, i = _read_single_quoted(src, i + 1, budget)
                buf.append(seg)
            elif nxt == "(":
                dynamic = True
                inner, i = _read_dollar_subst(src, i + 1, budget)
                substs.append(inner)
                buf.append(f"$({inner})")
            else:
                dynamic = True
                buf.append(ch)
                i += 1
        elif ch == "`":
            dynamic = True
            inner, i = _read_backtick_subst(src, i, budget)
            substs.append(inner)
            buf.append(f"`{inner}`")
        else:
            buf.append(ch)
            i += 1

    return _Token(kind="word", value="".join(buf), dynamic=dynamic, substitutions=tuple(substs)), i


def _tokenize_shell(cmd: str, budget: _StepBudget) -> list[_Token]:
    """Tokenize a shell command into words, operators, and heredoc bodies."""
    tokens: list[_Token] = []
    pending_heredocs: list[tuple[str, bool]] = []
    expect_heredoc_delim: bool | None = None
    i = 0
    n = len(cmd)

    while i < n:
        if not budget.tick():
            raise _LexError("step_limit")
        ch = cmd[i]
        if ch in (" ", "\t", "\r"):
            i += 1
            continue
        if ch == "#":
            nl = cmd.find("\n", i)
            i = n if nl == -1 else nl
            continue

        # Process substitution <( ... ) or >( ... )
        if ch in ("<", ">") and i + 1 < n and cmd[i + 1] == "(":
            inner, i = _read_dollar_subst(cmd, i + 1, budget)
            tokens.append(_Token(kind="word", value=f"{ch}({inner})", dynamic=True, substitutions=(inner,)))
            continue

        fd_redir = _is_fd_redirect(cmd, i)
        if fd_redir is not None:
            op, i = fd_redir
            tokens.append(_Token(kind="op", value=op))
            if op in ("<<", "<<-"):
                expect_heredoc_delim = op == "<<-"
            continue

        op_match = _read_operator(cmd, i)
        if op_match is not None:
            op, i = op_match
            tokens.append(_Token(kind="op", value=op))
            if op in ("<<", "<<-"):
                expect_heredoc_delim = op == "<<-"
            elif op == "\n" and pending_heredocs:
                i = _consume_heredocs(cmd, i, pending_heredocs, tokens, budget)
            continue

        tok, i = _read_word(cmd, i, budget)
        tokens.append(tok)
        if expect_heredoc_delim is not None:
            pending_heredocs.append((tok.value, expect_heredoc_delim))
            expect_heredoc_delim = None

    if pending_heredocs:
        _consume_heredocs(cmd, i, pending_heredocs, tokens, budget)

    return tokens


def parse_simple_command(cmd: str) -> list[str] | None:
    """Parse a single simple command into argv tokens, or return None if complex/unsafe.

    Returns None on pipes, lists (&&/||/;/newline), background &, redirections,
    subshells, command/process substitutions, dynamic expansions, prefix env
    assignments, or wrapper launchers.
    """
    if not cmd or not cmd.strip():
        return None
    budget = _StepBudget(10_000)
    try:
        tokens = _tokenize_shell(cmd, budget)
    except _LexError:
        return None

    if not tokens:
        return None

    argv: list[str] = []
    for tok in tokens:
        if tok.kind != "word" or tok.dynamic or tok.substitutions:
            return None
        if tok.value in _CONTROL_KEYWORDS:
            return None
        argv.append(tok.value)

    if not argv:
        return None
    if _ENV_ASSIGN_RE.match(argv[0]):
        return None
    if normalize_command_name(argv[0]) in _WRAPPERS:
        return None
    return argv


def match_allow_prefix(cmd: str, prefix: Sequence[str]) -> bool:
    """Return True iff cmd is a single simple command starting with exact prefix."""
    if not prefix:
        return False
    argv = parse_simple_command(cmd)
    if argv is None or len(argv) < len(prefix):
        return False
    if normalize_command_name(argv[0]) != normalize_command_name(prefix[0]):
        return False
    return all(argv[idx] == prefix[idx] for idx in range(1, len(prefix)))


def _combine_state(a: ArgvMatchState, b: ArgvMatchState) -> ArgvMatchState:
    """Merge two match states with precedence MATCHED > POSSIBLE > NO_MATCH."""
    if a == ArgvMatchState.MATCHED or b == ArgvMatchState.MATCHED:
        return ArgvMatchState.MATCHED
    if a == ArgvMatchState.POSSIBLE or b == ArgvMatchState.POSSIBLE:
        return ArgvMatchState.POSSIBLE
    return ArgvMatchState.NO_MATCH


def _match_argv_prefix_loose(tokens: Sequence[_Token], prefix: Sequence[str]) -> ArgvMatchState:
    """Match a simple command's tokens against a deny/ask prefix (allowing interspersed flags)."""
    if not tokens or not prefix:
        return ArgvMatchState.NO_MATCH

    head = tokens[0]
    if head.dynamic and not head.value.startswith(("/", "./")):
        return ArgvMatchState.POSSIBLE

    if normalize_command_name(head.value) != normalize_command_name(prefix[0]):
        return ArgvMatchState.NO_MATCH

    if len(prefix) == 1:
        return ArgvMatchState.MATCHED

    # Match remaining prefix elements in order, skipping interspersed flags (-x / --flag)
    p_idx = 1
    saw_dynamic = False
    for tok in tokens[1:]:
        if tok.value == prefix[p_idx]:
            p_idx += 1
            if p_idx == len(prefix):
                return ArgvMatchState.MATCHED
        elif tok.value.startswith("-"):
            continue
        elif tok.dynamic:
            saw_dynamic = True
        else:
            # Non-flag positional argument before matching subcommand
            continue

    return ArgvMatchState.POSSIBLE if saw_dynamic else ArgvMatchState.NO_MATCH


def _split_into_segments(tokens: Sequence[_Token]) -> list[list[_Token]]:
    """Split token stream into individual command segments, dropping redirect targets."""
    segments: list[list[_Token]] = []
    current: list[_Token] = []
    skip_next_word = False

    for tok in tokens:
        if tok.kind == "heredoc_body":
            continue
        if tok.kind == "op":
            if tok.value in _REDIRECT_OPS:
                skip_next_word = True
                continue
            if tok.value in _SEPARATOR_OPS or tok.value in _GROUP_OPS:
                if current:
                    segments.append(current)
                    current = []
                skip_next_word = False
                continue
        if skip_next_word:
            skip_next_word = False
            continue
        if not current and tok.value in _CONTROL_KEYWORDS:
            continue
        current.append(tok)

    if current:
        segments.append(current)
    return segments


def _unwrap_env(tokens: Sequence[_Token]) -> list[_Token]:
    """Strip env flags and VAR=val assignments to reveal the wrapped command."""
    i = 1
    n = len(tokens)
    while i < n:
        val = tokens[i].value
        if val == "--":
            i += 1
            break
        if val in ("-u", "-C", "-S"):
            i += 2
            continue
        if val.startswith("-"):
            i += 1
            continue
        if _ENV_ASSIGN_RE.match(val):
            i += 1
            continue
        break
    return list(tokens[i:])


def _unwrap_sudo(tokens: Sequence[_Token]) -> list[_Token]:
    """Strip sudo flags to reveal the wrapped command."""
    i = 1
    n = len(tokens)
    opts_with_arg = {"-u", "-g", "-p", "-h", "-C", "-T", "-r", "-t"}
    while i < n:
        val = tokens[i].value
        if val == "--":
            i += 1
            break
        if val in opts_with_arg:
            i += 2
            continue
        if val.startswith("-"):
            i += 1
            continue
        if _ENV_ASSIGN_RE.match(val):
            i += 1
            continue
        break
    return list(tokens[i:])


def _unwrap_xargs(tokens: Sequence[_Token]) -> list[_Token]:
    """Strip xargs flags to reveal the target utility."""
    i = 1
    n = len(tokens)
    opts_with_arg = {"-I", "-L", "-n", "-P", "-s", "-d", "-E", "-a"}
    while i < n:
        val = tokens[i].value
        if val == "--":
            i += 1
            break
        if val in opts_with_arg:
            i += 2
            continue
        if val.startswith("-"):
            i += 1
            continue
        break
    return list(tokens[i:])


def _unwrap_timeout(tokens: Sequence[_Token]) -> list[_Token]:
    """Strip timeout flags and duration argument."""
    i = 1
    n = len(tokens)
    opts_with_arg = {"-k", "-s", "--kill-after", "--signal"}
    while i < n:
        val = tokens[i].value
        if val == "--":
            i += 1
            break
        if val in opts_with_arg:
            i += 2
            continue
        if val.startswith("-"):
            i += 1
            continue
        # First positional is the duration; skip it
        i += 1
        break
    return list(tokens[i:])


def _extract_shell_c_arg(tokens: Sequence[_Token]) -> tuple[_Token | None, bool]:
    """If tokens invoke `sh/bash -c <script>`, return (script_token, is_c_invocation)."""
    i = 1
    n = len(tokens)
    while i < n:
        val = tokens[i].value
        if val == "--":
            return None, False
        if val.startswith("-") and not val.startswith("--") and "c" in val[1:]:
            if i + 1 < n:
                return tokens[i + 1], True
            return None, True
        if val.startswith("-"):
            i += 1
            continue
        break
    return None, False


def _unwrap_wrapper_tokens(head_name: str, segment: list[_Token]) -> list[_Token] | None:
    """If head_name is a non-nested command wrapper, return the unwrapped inner tokens."""
    if head_name == "env":
        return _unwrap_env(segment)
    if head_name == "sudo":
        return _unwrap_sudo(segment)
    if head_name == "xargs":
        return _unwrap_xargs(segment)
    if head_name == "timeout":
        return _unwrap_timeout(segment)
    if head_name in ("nohup", "command", "exec", "time", "builtin"):
        return segment[1:]
    return None


def _eval_nested_shell(
    head_name: str,
    segment: list[_Token],
    prefix: Sequence[str],
    depth: int,
    max_nested: int,
    budget: _StepBudget,
) -> ArgvMatchState:
    """Evaluate eval or sh/bash/su -c nested script invocations."""
    if head_name == "eval":
        if depth >= max_nested:
            return ArgvMatchState.POSSIBLE
        state = ArgvMatchState.POSSIBLE if any(t.dynamic for t in segment[1:]) else ArgvMatchState.NO_MATCH
        joined = " ".join(t.value for t in segment[1:])
        if joined.strip():
            nested = _eval_command(joined, prefix, depth + 1, max_nested, budget)
            return _combine_state(state, nested)
        return state

    if head_name in _SHELL_INTERPRETERS or head_name == "su":
        script_tok, is_c = _extract_shell_c_arg(segment)
        if is_c:
            if script_tok is None or depth >= max_nested:
                return ArgvMatchState.POSSIBLE
            state = ArgvMatchState.POSSIBLE if script_tok.dynamic else ArgvMatchState.NO_MATCH
            nested = _eval_command(script_tok.value, prefix, depth + 1, max_nested, budget)
            return _combine_state(state, nested)

    return ArgvMatchState.NO_MATCH


def _eval_segment(
    segment: list[_Token],
    prefix: Sequence[str],
    depth: int,
    max_nested: int,
    budget: _StepBudget,
) -> ArgvMatchState:
    """Evaluate a single command segment, unwrapping env/sudo/xargs/shell -c/eval."""
    if not budget.tick():
        return ArgvMatchState.POSSIBLE

    idx = 0
    while idx < len(segment) and _ENV_ASSIGN_RE.match(segment[idx].value):
        idx += 1
    segment = segment[idx:]
    if not segment:
        return ArgvMatchState.NO_MATCH

    state = _match_argv_prefix_loose(segment, prefix)
    if state == ArgvMatchState.MATCHED:
        return state

    head_name = normalize_command_name(segment[0].value)
    unwrapped = _unwrap_wrapper_tokens(head_name, segment)
    if unwrapped:
        return _combine_state(state, _eval_segment(unwrapped, prefix, depth, max_nested, budget))

    nested_state = _eval_nested_shell(head_name, segment, prefix, depth, max_nested, budget)
    return _combine_state(state, nested_state)


def _eval_command(
    cmd: str,
    prefix: Sequence[str],
    depth: int,
    max_nested: int,
    budget: _StepBudget,
) -> ArgvMatchState:
    """Recursively tokenize and evaluate a shell command string."""
    if not cmd or not cmd.strip():
        return ArgvMatchState.NO_MATCH
    if depth > max_nested:
        return ArgvMatchState.POSSIBLE

    try:
        tokens = _tokenize_shell(cmd, budget)
    except _LexError:
        return ArgvMatchState.POSSIBLE

    state = ArgvMatchState.NO_MATCH

    # Inspect embedded command/process substitutions and heredoc bodies
    for tok in tokens:
        if not budget.tick():
            return ArgvMatchState.POSSIBLE
        for subst in tok.substitutions:
            if depth >= max_nested:
                state = _combine_state(state, ArgvMatchState.POSSIBLE)
            else:
                sub_state = _eval_command(subst, prefix, depth + 1, max_nested, budget)
                state = _combine_state(state, sub_state)
        if tok.kind == "heredoc_body" and tok.value.strip():
            if depth >= max_nested:
                state = _combine_state(state, ArgvMatchState.POSSIBLE)
            else:
                hd_state = _eval_command(tok.value, prefix, depth + 1, max_nested, budget)
                state = _combine_state(state, hd_state)
        if state == ArgvMatchState.MATCHED:
            return state

    for segment in _split_into_segments(tokens):
        seg_state = _eval_segment(segment, prefix, depth, max_nested, budget)
        state = _combine_state(state, seg_state)
        if state == ArgvMatchState.MATCHED:
            return state

    return state


def match_deny_or_ask(
    cmd: str,
    prefix: Sequence[str],
    *,
    max_nested: int = 3,
    max_steps: int = 10_000,
) -> ArgvMatchState:
    """Match a shell command against a deny/ask argv prefix, failing closed on obfuscation."""
    if not prefix or not cmd or not cmd.strip():
        return ArgvMatchState.NO_MATCH
    budget = _StepBudget(max_steps)
    return _eval_command(cmd, prefix, depth=0, max_nested=max_nested, budget=budget)
