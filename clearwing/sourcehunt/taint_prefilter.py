"""Deterministic sharded polyglot taint prefilter (with optional Rust binary acceleration)."""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

NOISE_DIRS: frozenset[str] = frozenset(
    {".git", "node_modules", "vendor", "target", "__pycache__", ".venv", "dist", "build", "tests"}
)
SUPPORTED_EXTS: frozenset[str] = frozenset(
    {".py", ".js", ".ts", ".go", ".rs", ".java", ".php", ".c", ".cpp", ".h", ".rb", ".sh", ".sol"}
)
MAX_FILE_BYTES: int = 512 * 1024

_SINK_WEIGHTS: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    ("deserialize", 0.90, re.compile(r"\b(?:pickle\.loads|yaml\.load|unserialize|ObjectInputStream)\b")),
    ("os_exec", 0.85, re.compile(r"\b(?:os\.system|subprocess\.(?:Popen|run|call)|exec\.Command|Runtime\.getRuntime\(\)\.exec|system\(|popen\()\b")),
    ("sql", 0.80, re.compile(r"\b(?:execute|executemany|rawQuery|SELECT\s+.+\s+FROM)\b")),
    ("code_exec", 0.70, re.compile(r"\b(?:eval|exec|Function)\s*\(")),
    ("path", 0.70, re.compile(r"\b(?:open|send_file|os\.path\.join|filepath\.Join)\s*\(")),
    ("ssrf", 0.55, re.compile(r"\b(?:requests\.(?:get|post)|urllib\.request\.urlopen|http\.Get|fetch\()\b")),
)
_SOURCE_RE = re.compile(
    r"\b(?:request\.(?:args|form|json|headers|cookies)|req\.(?:query|body|params)|os\.environ|sys\.argv|\$_GET|\$_POST)\b"
)
_HOT_DIRS = frozenset({"routes", "handlers", "controllers", "auth", "admin", "api"})


@dataclass(frozen=True)
class PrefilterHit:
    path: str
    score: float
    sink_classes: tuple[str, ...]
    has_taint_source: bool
    hot_dir: bool


def _rust_binary_path() -> Path:
    return (
        Path(__file__).resolve().parents[2]
        / "crates"
        / "clearwing-taint-prefilter"
        / "target"
        / "release"
        / "clearwing-taint-prefilter"
    )


def scan_taint_prefilter(
    root: Path,
    *,
    shard_idx: int = 0,
    shard_total: int = 1,
    limit: int = 100,
    prefer_rust: bool = True,
) -> list[PrefilterHit]:
    """Deterministically rank candidate files across shard ``shard_idx/shard_total``."""
    if shard_total < 1 or not (0 <= shard_idx < shard_total):
        raise ValueError("Invalid shard_idx / shard_total")

    rust_bin = _rust_binary_path()
    if prefer_rust and rust_bin.is_file():
        proc = subprocess.run(
            [
                str(rust_bin),
                "--root",
                str(root),
                "--shard-idx",
                str(shard_idx),
                "--shard-total",
                str(shard_total),
                "--limit",
                str(limit),
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            raw = json.loads(proc.stdout)
            return [
                PrefilterHit(
                    path=item["path"],
                    score=float(item["score"]),
                    sink_classes=tuple(item["sink_classes"]),
                    has_taint_source=bool(item["has_taint_source"]),
                    hot_dir=bool(item["hot_dir"]),
                )
                for item in raw
            ]

    files: list[Path] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in SUPPORTED_EXTS:
            continue
        if any(part in NOISE_DIRS for part in p.relative_to(root).parts):
            continue
        try:
            if p.stat().st_size > MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        files.append(p)

    sharded = [f for idx, f in enumerate(files) if idx % shard_total == shard_idx]
    hits: list[PrefilterHit] = []
    for fpath in sharded:
        text = fpath.read_text(encoding="utf-8", errors="replace")
        matched_sinks: list[str] = []
        score = 0.0
        for cls_name, weight, pat in _SINK_WEIGHTS:
            if pat.search(text):
                matched_sinks.append(cls_name)
                score += weight
        if not matched_sinks:
            continue
        has_src = bool(_SOURCE_RE.search(text))
        rel_parts = {part.lower() for part in fpath.relative_to(root).parts[:-1]}
        is_hot = bool(rel_parts & _HOT_DIRS)
        if has_src:
            score += 0.50
        if is_hot:
            score += 0.25
        hits.append(
            PrefilterHit(
                path=fpath.relative_to(root).as_posix(),
                score=round(score, 3),
                sink_classes=tuple(matched_sinks),
                has_taint_source=has_src,
                hot_dir=is_hot,
            )
        )

    hits.sort(key=lambda h: (-h.score, h.path))
    return hits[:limit]
