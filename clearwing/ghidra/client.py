"""Hardened REST client for the zero-egress Ghidra headless sidecar."""

from __future__ import annotations

import json
import mimetypes
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from clearwing.mcp.http_client import (
    MCPSSRFError,
    check_same_origin_redirect,
    validate_mcp_headers,
)

MAX_UPLOAD_BYTES: int = 512 * 1024 * 1024
MAX_RESPONSE_BYTES: int = 8 * 1024 * 1024
TOOL_OUTPUT_CLIP_BYTES: int = 96 * 1024
MAX_REDIRECTS: int = 5

JOB_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
ADDR_RE = re.compile(r"^(0x)?[0-9a-fA-F]{1,16}$")

_HIGH_RISK_SINKS: frozenset[str] = frozenset(
    {
        "strcpy",
        "strcat",
        "sprintf",
        "vsprintf",
        "gets",
        "memcpy",
        "memmove",
        "system",
        "popen",
        "execve",
        "execl",
        "execlp",
        "execvp",
        "dlopen",
        "mprotect",
        "setuid",
        "setgid",
        "chroot",
        "scanf",
        "sscanf",
        "fscanf",
        "realpath",
        "mktemp",
        "eval",
    }
)

_SURFACE_KEYWORDS: tuple[tuple[str, int], ...] = (
    ("parse", 15),
    ("decode", 15),
    ("deserialize", 20),
    ("unmarshal", 20),
    ("recv", 15),
    ("read", 10),
    ("accept", 12),
    ("http", 12),
    ("uri", 10),
    ("url", 10),
    ("auth", 15),
    ("login", 15),
    ("token", 12),
    ("jwt", 15),
    ("crypt", 12),
    ("decrypt", 12),
    ("verify", 12),
    ("sign", 10),
    ("handle", 10),
    ("dispatch", 10),
    ("ioctl", 18),
    ("syscall", 18),
    ("cmd", 14),
    ("exec", 18),
    ("sql", 14),
    ("query", 10),
    ("xml", 12),
    ("json", 10),
    ("upload", 14),
    ("zip", 12),
    ("tar", 12),
    ("path", 10),
    ("file", 8),
)


class GhidraError(RuntimeError):
    """Raised when a Ghidra REST sidecar request fails."""


class GhidraValidationError(ValueError):
    """Raised when Ghidra client inputs violate validation or confinement rules."""


class GhidraResponseTooLargeError(GhidraError):
    """Raised when a Ghidra REST response exceeds ``MAX_RESPONSE_BYTES``."""


def validate_job_id(job_id: str) -> str:
    """Validate ``job_id`` against strict allowlist regex to prevent path traversal."""
    if not isinstance(job_id, str) or not JOB_ID_RE.match(job_id):
        raise GhidraValidationError(
            f"Invalid Ghidra job_id {job_id!r}: must match {JOB_ID_RE.pattern}"
        )
    return job_id


def validate_addr(addr: str) -> str:
    """Validate ``addr`` against strict hex address regex to prevent path traversal."""
    if not isinstance(addr, str) or not ADDR_RE.match(addr):
        raise GhidraValidationError(
            f"Invalid Ghidra address {addr!r}: must match {ADDR_RE.pattern}"
        )
    return addr


def clip_tool_output(text: str, *, max_bytes: int = TOOL_OUTPUT_CLIP_BYTES) -> str:
    """Clip tool output to ``max_bytes`` UTF-8 bytes with an explicit truncation note."""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text

    note = f"\n... [truncated: showing first {max_bytes} of {len(encoded)} bytes]"
    note_bytes = note.encode("utf-8")
    if len(note_bytes) >= max_bytes:
        return note_bytes[:max_bytes].decode("utf-8", errors="ignore")

    budget = max_bytes - len(note_bytes)
    clipped = encoded[:budget].decode("utf-8", errors="ignore")
    return clipped + note


def normalize_upload_response(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize upload responses so SHA-256 ``cache_hit`` / ``reused_job_id`` map to ``job_id``."""
    result = dict(payload)
    reused = result.get("reused_job_id")
    job_id = result.get("job_id")

    if not job_id and isinstance(reused, str) and reused:
        result["job_id"] = reused
        result.setdefault("cache_hit", True)
    else:
        result.setdefault("cache_hit", bool(result.get("cache_hit", False)))

    normalized_id = result.get("job_id")
    if isinstance(normalized_id, str) and normalized_id:
        validate_job_id(normalized_id)
    return result


def score_attack_surface_function(fn: Mapping[str, Any]) -> tuple[int, list[str]]:
    """Deterministically compute a security-relevance score and reasons for a function."""
    score = 0
    reasons: list[str] = []

    name = str(fn.get("name", ""))
    lower_name = name.lower()

    for sink in sorted(_HIGH_RISK_SINKS):
        if sink in lower_name:
            score += 30
            reasons.append(f"name matches sink '{sink}'")
            break

    for keyword, weight in _SURFACE_KEYWORDS:
        if keyword in lower_name:
            score += weight
            reasons.append(f"name matches '{keyword}'")

    callees_raw = fn.get("callees") or fn.get("called_functions") or []
    if isinstance(callees_raw, list):
        matched_sinks = sorted(
            {
                sink
                for callee in callees_raw
                for sink in _HIGH_RISK_SINKS
                if sink in str(callee).lower()
            }
        )
        if matched_sinks:
            score += 25 * len(matched_sinks)
            reasons.append(f"calls sinks: {', '.join(matched_sinks)}")

    if fn.get("is_exported") or fn.get("exported"):
        score += 15
        reasons.append("exported symbol")

    xrefs_in = fn.get("xrefs_in", fn.get("caller_count", 0))
    if isinstance(xrefs_in, int) and xrefs_in > 0:
        score += min(xrefs_in * 2, 20)
        reasons.append(f"{xrefs_in} incoming xrefs")

    size = fn.get("size", fn.get("instruction_count", 0))
    if isinstance(size, int) and size >= 64:
        score += min(size // 64, 15)
        reasons.append(f"size {size}")

    return score, reasons


class _SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """urllib redirect handler that refuses cross-origin redirects."""

    def __init__(self, max_redirects: int = MAX_REDIRECTS) -> None:
        super().__init__()
        self._max_redirects = max_redirects
        self._redirects = 0

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        self._redirects += 1
        if self._redirects > self._max_redirects:
            raise GhidraError(f"Too many redirects (exceeded {self._max_redirects})")
        try:
            check_same_origin_redirect(req.full_url, newurl)
        except MCPSSRFError as exc:
            raise GhidraError(str(exc)) from exc
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class GhidraClient:
    """Hardened client for the opt-in zero-egress Ghidra headless REST sidecar."""

    def __init__(
        self,
        base_url: str,
        *,
        token: str | None = None,
        workspace_root: Path | None = None,
        timeout: float = 60.0,
        max_upload_bytes: int = MAX_UPLOAD_BYTES,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
    ) -> None:
        parsed = urllib.parse.urlsplit(base_url.strip())
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise GhidraValidationError(f"Invalid Ghidra base_url: {base_url!r}")
        self.base_url: str = base_url.strip().rstrip("/")
        self.workspace_root: Path | None = (
            workspace_root.resolve() if workspace_root is not None else None
        )
        self.timeout: float = timeout
        self.max_upload_bytes: int = max_upload_bytes
        self.max_response_bytes: int = max_response_bytes

        base_headers: dict[str, str] = {"Accept": "application/json"}
        if token:
            base_headers["Authorization"] = f"Bearer {token}"
        self._headers: dict[str, str] = validate_mcp_headers(base_headers)

    def _build_opener(self) -> urllib.request.OpenerDirector:
        # ProxyHandler({}) disables all proxy usage (Proxy=None semantics).
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _SameOriginRedirectHandler(max_redirects=MAX_REDIRECTS),
        )

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, str | int] | None = None,
        body: bytes | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> Any:
        url = f"{self.base_url}{path}"
        if query:
            url = f"{url}?{urllib.parse.urlencode(query)}"

        headers = dict(self._headers)
        if extra_headers:
            headers.update(validate_mcp_headers(extra_headers))

        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        opener = self._build_opener()

        try:
            with opener.open(req, timeout=self.timeout) as resp:
                raw = self._read_bounded(resp)
        except GhidraError:
            raise
        except urllib.error.HTTPError as exc:
            detail = exc.read(1024).decode("utf-8", errors="replace")
            raise GhidraError(f"Ghidra HTTP {exc.code} for {path}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise GhidraError(f"Ghidra connection error for {path}: {exc.reason}") from exc

        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise GhidraError(f"Invalid JSON response from Ghidra for {path}: {exc}") from exc

    def _read_bounded(self, resp: Any) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > self.max_response_bytes:
                raise GhidraResponseTooLargeError(
                    f"Ghidra response exceeded {self.max_response_bytes} bytes"
                )
            chunks.append(chunk)
        return b"".join(chunks)

    def _resolve_upload_path(self, file_path: str | Path) -> Path:
        candidate = Path(file_path)
        if self.workspace_root is not None and not candidate.is_absolute():
            candidate = self.workspace_root / candidate
        resolved = candidate.resolve()

        if self.workspace_root is not None:
            try:
                resolved.relative_to(self.workspace_root)
            except ValueError as exc:
                raise GhidraValidationError(
                    f"File path {file_path!s} escapes workspace root {self.workspace_root!s}"
                ) from exc

        if not resolved.is_file():
            raise GhidraValidationError(f"Upload target is not a regular file: {resolved}")

        size = resolved.stat().st_size
        if size > self.max_upload_bytes:
            raise GhidraValidationError(
                f"File {resolved.name!r} size {size} exceeds MAX_UPLOAD_BYTES "
                f"({self.max_upload_bytes})"
            )
        return resolved

    def status(self) -> dict[str, Any]:
        """Return health/status metadata from the Ghidra REST sidecar."""
        data = self._request_json("GET", "/health")
        return data if isinstance(data, dict) else {"status": data}

    def analyze(self, file_path: str | Path) -> dict[str, Any]:
        """Upload a binary from the workspace for headless Ghidra analysis."""
        resolved = self._resolve_upload_path(file_path)
        boundary = f"----ClearwingGhidra{secrets.token_hex(12)}"
        filename = resolved.name.replace('"', "_").replace("\r", "").replace("\n", "")
        mime_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        file_bytes = resolved.read_bytes()

        body = b"".join(
            [
                f"--{boundary}\r\n".encode("ascii"),
                (
                    f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
                ).encode(),
                f"Content-Type: {mime_type}\r\n\r\n".encode("ascii"),
                file_bytes,
                f"\r\n--{boundary}--\r\n".encode("ascii"),
            ]
        )
        data = self._request_json(
            "POST",
            "/analyze",
            body=body,
            extra_headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        )
        if not isinstance(data, dict):
            raise GhidraError("Ghidra /analyze returned non-object response")
        return normalize_upload_response(data)

    def job(self, job_id: str) -> dict[str, Any]:
        """Retrieve status and metadata for an analysis job."""
        safe_job_id = validate_job_id(job_id)
        data = self._request_json("GET", f"/jobs/{safe_job_id}")
        return data if isinstance(data, dict) else {"job_id": safe_job_id, "data": data}

    def functions(self, job_id: str, limit: int = 100) -> list[dict[str, Any]]:
        """List discovered functions for ``job_id``."""
        safe_job_id = validate_job_id(job_id)
        if limit <= 0:
            raise GhidraValidationError("limit must be positive")
        data = self._request_json(
            "GET",
            f"/jobs/{safe_job_id}/functions",
            query={"limit": limit},
        )
        if isinstance(data, dict):
            items = data.get("functions", [])
        elif isinstance(data, list):
            items = data
        else:
            items = []
        return [item for item in items if isinstance(item, dict)]

    def decompile(self, job_id: str, addr: str) -> dict[str, Any]:
        """Decompile the function at ``addr`` in ``job_id``, clipping oversized output."""
        safe_job_id = validate_job_id(job_id)
        safe_addr = validate_addr(addr)
        data = self._request_json("GET", f"/jobs/{safe_job_id}/decompile/{safe_addr}")
        result: dict[str, Any] = (
            dict(data)
            if isinstance(data, dict)
            else {"job_id": safe_job_id, "addr": safe_addr, "code": str(data)}
        )
        for field in ("code", "decompiled", "c_code", "source"):
            if isinstance(result.get(field), str):
                result[field] = clip_tool_output(result[field])
        return result

    def strings(self, job_id: str, limit: int = 200) -> list[dict[str, Any]]:
        """List extracted strings for ``job_id``."""
        safe_job_id = validate_job_id(job_id)
        if limit <= 0:
            raise GhidraValidationError("limit must be positive")
        data = self._request_json(
            "GET",
            f"/jobs/{safe_job_id}/strings",
            query={"limit": limit},
        )
        if isinstance(data, dict):
            items = data.get("strings", [])
        elif isinstance(data, list):
            items = data
        else:
            items = []
        return [item for item in items if isinstance(item, dict)]

    def attack_surface(self, job_id: str, limit: int = 30) -> list[dict[str, Any]]:
        """Deterministically rank functions by security-relevance score."""
        safe_job_id = validate_job_id(job_id)
        if limit <= 0:
            raise GhidraValidationError("limit must be positive")
        fetch_limit = max(limit * 10, 500)
        funcs = self.functions(safe_job_id, limit=fetch_limit)

        scored: list[tuple[int, str, str, dict[str, Any]]] = []
        for fn in funcs:
            score, reasons = score_attack_surface_function(fn)
            enriched = dict(fn)
            enriched["security_score"] = score
            enriched["reasons"] = reasons
            name = str(fn.get("name", ""))
            addr = str(fn.get("address", fn.get("addr", "")))
            scored.append((score, name, addr, enriched))

        scored.sort(key=lambda item: (-item[0], item[1], item[2]))
        return [item[3] for item in scored[:limit]]


__all__ = [
    "ADDR_RE",
    "GhidraClient",
    "GhidraError",
    "GhidraResponseTooLargeError",
    "GhidraValidationError",
    "JOB_ID_RE",
    "MAX_REDIRECTS",
    "MAX_RESPONSE_BYTES",
    "MAX_UPLOAD_BYTES",
    "TOOL_OUTPUT_CLIP_BYTES",
    "clip_tool_output",
    "normalize_upload_response",
    "score_attack_surface_function",
    "validate_addr",
    "validate_job_id",
]
