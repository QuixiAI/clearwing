from __future__ import annotations

import hashlib
import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")


@dataclass(frozen=True)
class SpillResult:
    """Result of evaluating whether a tool output should spill to disk."""

    spilled: bool
    content: str
    spill_path: str | None
    total_bytes: int
    sha256: str


def _sanitize_component(value: str, fallback: str) -> str:
    cleaned = _SAFE_NAME_RE.sub("_", value).strip("._")
    return cleaned[:80] if cleaned else fallback


def _decode_utf8_prefix(data: bytes, max_bytes: int) -> str:
    if max_bytes <= 0 or not data:
        return ""
    chunk = data[:max_bytes]
    for trim in range(4):
        end = len(chunk) - trim
        if end <= 0:
            return ""
        try:
            return chunk[:end].decode("utf-8")
        except UnicodeDecodeError:
            continue
    return chunk.decode("utf-8", errors="ignore")


def _decode_utf8_suffix(data: bytes, max_bytes: int) -> str:
    if max_bytes <= 0 or not data:
        return ""
    chunk = data[-max_bytes:]
    for trim in range(4):
        if trim >= len(chunk):
            return ""
        try:
            return chunk[trim:].decode("utf-8")
        except UnicodeDecodeError:
            continue
    return chunk.decode("utf-8", errors="ignore")


class ToolOutputSpiller:
    """Spill oversized tool outputs atomically to disk and return a UTF-8 preview."""

    def __init__(
        self,
        base_dir: Path,
        max_inline_bytes: int = 16384,
        preview_head_bytes: int = 4096,
        preview_tail_bytes: int = 2048,
    ) -> None:
        if max_inline_bytes < 0:
            raise ValueError("max_inline_bytes must be >= 0")
        if preview_head_bytes < 0 or preview_tail_bytes < 0:
            raise ValueError("preview byte limits must be >= 0")
        self.base_dir = Path(base_dir)
        self.max_inline_bytes = max_inline_bytes
        self.preview_head_bytes = preview_head_bytes
        self.preview_tail_bytes = preview_tail_bytes

    def _ensure_base_dir(self) -> None:
        if self.base_dir.is_symlink():
            raise OSError(f"Spill base directory must not be a symlink: {self.base_dir}")
        self.base_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.base_dir, 0o700)

    def _write_atomic(self, final_path: Path, data: bytes) -> None:
        if final_path.is_symlink():
            raise OSError(f"Refusing to spill onto symlink target: {final_path}")

        tmp_name = f".{final_path.name}.{secrets.token_hex(8)}.tmp"
        tmp_path = self.base_dir / tmp_name
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW

        fd = os.open(tmp_path, flags, 0o600)
        try:
            view = memoryview(data)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
            os.fsync(fd)
        except BaseException:
            os.close(fd)
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
        else:
            os.close(fd)

        try:
            os.link(tmp_path, final_path)
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    def maybe_spill(self, tool_name: str, call_id: str, content: str) -> SpillResult:
        """Spill content to disk if its UTF-8 size exceeds ``max_inline_bytes``."""
        raw = content.encode("utf-8")
        total_bytes = len(raw)
        digest = hashlib.sha256(raw).hexdigest()

        if total_bytes <= self.max_inline_bytes:
            return SpillResult(
                spilled=False,
                content=content,
                spill_path=None,
                total_bytes=total_bytes,
                sha256=digest,
            )

        self._ensure_base_dir()
        safe_tool = _sanitize_component(tool_name, "tool")
        safe_call = _sanitize_component(call_id, "call")
        final_path = self.base_dir / f"{safe_tool}_{safe_call}.txt"
        self._write_atomic(final_path, raw)

        head = _decode_utf8_prefix(raw, self.preview_head_bytes)
        tail = _decode_utf8_suffix(raw, self.preview_tail_bytes)
        omitted_bytes = max(0, total_bytes - len(head.encode("utf-8")) - len(tail.encode("utf-8")))

        preview = (
            f"{head}\n"
            f"... [truncated {omitted_bytes} of {total_bytes} bytes; "
            f"full output saved to {final_path}] ...\n"
            f"{tail}"
        )
        return SpillResult(
            spilled=True,
            content=preview,
            spill_path=str(final_path),
            total_bytes=total_bytes,
            sha256=digest,
        )
