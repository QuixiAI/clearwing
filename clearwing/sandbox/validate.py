"""Strict validation for sandbox exec requests, environment variables, and workdirs."""

from __future__ import annotations

import posixpath
from collections.abc import Mapping, Sequence

MAX_SCOPE_ENTRIES: int = 8192
MAX_SCOPE_BYTES: int = 120 * 1024

FORBIDDEN_ENV_PREFIXES: tuple[str, ...] = (
    "CLEARWING_",
    "ARTEX_",
    "PG",
    "AWS_",
    "GCP_",
    "AZURE_",
    "LD_",
    "GIT_SSH_",
    "GIT_CONFIG_",
)

FORBIDDEN_ENV_SUFFIXES: tuple[str, ...] = (
    "_KEY",
    "_TOKEN",
    "_PASSWORD",
    "_SECRET",
    "_PROXY",
)

FORBIDDEN_ENV_EXACT: frozenset[str] = frozenset(
    {
        "BASH_ENV",
        "ENV",
        "SHELLOPTS",
        "BASHOPTS",
        "PS4",
        "IFS",
        "PROMPT_COMMAND",
        "GCONV_PATH",
        "GLIBC_TUNABLES",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONHOME",
        "PYTHONPYCACHEPREFIX",
        "NODE_OPTIONS",
        "PERL5OPT",
        "PERL5LIB",
        "RUBYOPT",
        "JAVA_TOOL_OPTIONS",
        "PATH",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
    }
)


class ExecValidationError(ValueError):
    """Raised when a sandbox exec request violates security or boundary constraints."""


def is_forbidden_env_name(name: str) -> bool:
    """Return ``True`` if ``name`` is forbidden in a sandbox exec environment."""
    if not name:
        return True
    upper = name.upper()
    if name in FORBIDDEN_ENV_EXACT or upper in FORBIDDEN_ENV_EXACT:
        return True
    if upper.startswith(FORBIDDEN_ENV_PREFIXES):
        return True
    if upper.endswith(FORBIDDEN_ENV_SUFFIXES):
        return True
    return False


def validate_env(env: Mapping[str, str]) -> None:
    """Validate environment variables for sandbox execution.

    Raises ``ExecValidationError`` on forbidden names, malformed keys, or NUL bytes.
    Never silently drops entries.
    """
    for key, value in env.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ExecValidationError("Environment keys and values must be strings")
        if "\x00" in key or "\x00" in value:
            raise ExecValidationError(f"NUL byte not allowed in environment entry {key!r}")
        if not key or "=" in key:
            raise ExecValidationError(f"Invalid environment variable name: {key!r}")
        if is_forbidden_env_name(key):
            raise ExecValidationError(f"Forbidden environment variable: {key!r}")


def validate_workdir(workdir: str, *, allowed_root: str = "/workspace") -> str:
    """Normalize a POSIX ``workdir`` and verify it stays inside ``allowed_root``."""
    if not isinstance(workdir, str) or not workdir:
        raise ExecValidationError("Workdir must be a non-empty string")
    if "\x00" in workdir or "\x00" in allowed_root:
        raise ExecValidationError("NUL byte not allowed in workdir")
    if not allowed_root.startswith("/"):
        raise ExecValidationError(f"allowed_root must be an absolute POSIX path: {allowed_root!r}")

    norm_root = posixpath.normpath(allowed_root)
    candidate = workdir if workdir.startswith("/") else posixpath.join(norm_root, workdir)
    normalized = posixpath.normpath(candidate)

    if norm_root == "/":
        return normalized
    if normalized != norm_root and not normalized.startswith(norm_root + "/"):
        raise ExecValidationError(
            f"Workdir {workdir!r} (normalized {normalized!r}) escapes allowed root {norm_root!r}"
        )
    return normalized


def validate_exec_request(
    argv: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
    workdir: str = "/workspace",
    scope_entries: Sequence[str] = (),
    allowed_root: str = "/workspace",
) -> None:
    """Validate an exec request's argv, env, workdir, and scope list."""
    if not argv:
        raise ExecValidationError("argv must be non-empty")
    for idx, arg in enumerate(argv):
        if not isinstance(arg, str):
            raise ExecValidationError(f"argv[{idx}] must be a string")
        if "\x00" in arg:
            raise ExecValidationError(f"NUL byte not allowed in argv[{idx}]")
    if not argv[0]:
        raise ExecValidationError("argv[0] must be non-empty")

    if env is not None:
        validate_env(env)

    validate_workdir(workdir, allowed_root=allowed_root)

    if len(scope_entries) > MAX_SCOPE_ENTRIES:
        raise ExecValidationError(
            f"scope_entries exceeds maximum of {MAX_SCOPE_ENTRIES} entries "
            f"(got {len(scope_entries)})"
        )

    total_bytes = 0
    for idx, entry in enumerate(scope_entries):
        if not isinstance(entry, str):
            raise ExecValidationError(f"scope_entries[{idx}] must be a string")
        if "\x00" in entry:
            raise ExecValidationError(f"NUL byte not allowed in scope_entries[{idx}]")
        total_bytes += len(entry.encode("utf-8"))
        if total_bytes > MAX_SCOPE_BYTES:
            raise ExecValidationError(
                f"scope_entries exceeds maximum size of {MAX_SCOPE_BYTES} bytes"
            )


__all__ = [
    "ExecValidationError",
    "FORBIDDEN_ENV_EXACT",
    "FORBIDDEN_ENV_PREFIXES",
    "FORBIDDEN_ENV_SUFFIXES",
    "MAX_SCOPE_BYTES",
    "MAX_SCOPE_ENTRIES",
    "is_forbidden_env_name",
    "validate_env",
    "validate_exec_request",
    "validate_workdir",
]
