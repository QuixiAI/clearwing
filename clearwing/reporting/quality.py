"""Reporting honesty, proof-quality rendering, and serialization hardening helpers."""

from __future__ import annotations

import csv
import io
import os
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_BACKTICK_RUN = re.compile(r"`+")
_FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
_UNSAFE_FILENAME_RE = re.compile(r"[/\\:*?\"<>|\s]+")
_MULTI_UNDERSCORE_RE = re.compile(r"_+")
_CONTROL_STRIP_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class VerificationTriState(str, Enum):
    """Explicit three-state verification status for a finding."""

    PRESENT = "present"
    MISSING = "missing"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class ProofQuality:
    """Structured honesty and provenance metadata attached to a finding report."""

    verification_state: VerificationTriState
    poe_level: str
    confidence_rationale: str = ""
    counterevidence: str = ""
    evidence_version: int = 0
    report_evidence_version: int = 0
    bound_traffic_count: int = 0


def is_stale(quality: ProofQuality) -> bool:
    """Return True when newer evidence exists than the report was built from."""
    return quality.evidence_version > quality.report_evidence_version


def _single_line(text: str) -> str:
    cleaned = _CONTROL_STRIP_RE.sub("", text)
    return " ".join(cleaned.replace("\r\n", "\n").replace("\r", "\n").splitlines()).strip()


def render_quality_bullets(quality: ProofQuality) -> str:
    """Render proof-quality honesty bullets without conflating UNAVAILABLE with unverified."""
    state_labels: dict[VerificationTriState, str] = {
        VerificationTriState.PRESENT: "verified (verification evidence present)",
        VerificationTriState.MISSING: "unverified (verification evidence missing)",
        VerificationTriState.UNAVAILABLE: "unavailable (verification environment unavailable)",
    }
    poe_label = _single_line(quality.poe_level) or "unspecified"
    bullets: list[str] = [
        f"- Verification: {state_labels[quality.verification_state]}",
        f"- PoE Level: {poe_label}",
    ]

    if quality.bound_traffic_count <= 0:
        bullets.append("- Traffic Evidence: no bound traffic evidence")
    else:
        bullets.append(f"- Traffic Evidence: {quality.bound_traffic_count} bound traffic record(s)")

    if is_stale(quality):
        bullets.append(
            "- Stale Report Notice: report rendered from evidence "
            f"v{quality.report_evidence_version}; latest evidence is v{quality.evidence_version}"
        )

    rationale = _single_line(quality.confidence_rationale)
    bullets.append(f"- Confidence Rationale: {rationale or 'none provided'}")

    counter = _single_line(quality.counterevidence)
    bullets.append(f"- Counterevidence: {counter or 'none recorded'}")

    return "\n".join(bullets)


def render_coverage_gaps(gaps: Sequence[tuple[str, str]], *, limit: int = 200) -> str:
    """Render coverage gaps as Markdown bullets with an explicit overflow cap."""
    if not gaps:
        return "- No coverage gaps recorded."

    effective_limit = max(0, limit)
    lines: list[str] = []
    for scope, reason in gaps[:effective_limit]:
        clean_scope = _single_line(scope) or "unspecified"
        clean_reason = _single_line(reason) or "no reason provided"
        lines.append(f"- **{clean_scope}**: {clean_reason}")

    omitted = len(gaps) - effective_limit
    if omitted > 0:
        lines.append(f"- ... and {omitted} more coverage gap(s) omitted (limit={effective_limit}).")

    return "\n".join(lines)


def fenced_block(text: str, lang: str = "") -> str:
    """Wrap ``text`` in a backtick code fence strictly longer than any run in ``text``."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    longest = max((len(match.group(0)) for match in _BACKTICK_RUN.finditer(normalized)), default=0)
    fence = "`" * max(3, longest + 1)
    safe_lang = re.sub(r"[^A-Za-z0-9_+.-]", "", lang)
    return f"{fence}{safe_lang}\n{normalized}\n{fence}"


def _utf8_truncate(text: str, max_bytes: int) -> str:
    """Truncate ``text`` to at most ``max_bytes`` UTF-8 bytes on a valid character boundary."""
    if max_bytes <= 0:
        return ""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    cut = max_bytes
    while cut > 0 and (raw[cut] & 0xC0) == 0x80:
        cut -= 1
    return raw[:cut].decode("utf-8")


def _find_open_fence(text: str) -> tuple[str, int] | None:
    """Return ``(fence_char, fence_len)`` if ``text`` ends inside an unclosed code fence."""
    open_fence: tuple[str, int] | None = None
    for line in text.splitlines():
        if open_fence is None:
            match = _FENCE_OPEN_RE.match(line)
            if match is not None:
                marker = match.group(1)
                info = match.group(2)
                if marker[0] == "`" and "`" in info:
                    continue
                open_fence = (marker[0], len(marker))
        else:
            fchar, flen = open_fence
            stripped = line.lstrip(" ")
            indent = len(line) - len(stripped)
            if indent <= 3 and stripped.rstrip(" \t") and set(stripped.rstrip(" \t")) == {fchar}:
                if len(stripped.rstrip(" \t")) >= flen:
                    open_fence = None
    return open_fence


def truncate_markdown_balanced(text: str, *, max_bytes: int = 8192) -> str:
    """Truncate Markdown on a valid UTF-8 boundary and close any open code fence."""
    if max_bytes <= 0:
        return ""
    if len(text.encode("utf-8")) <= max_bytes:
        return text

    notice = f"\n\n_[Truncated to {max_bytes} bytes]_"
    notice_bytes = len(notice.encode("utf-8"))
    if notice_bytes >= max_bytes:
        return _utf8_truncate(text, max_bytes)

    budget = max_bytes - notice_bytes
    prefix = _utf8_truncate(text, budget)
    open_fence = _find_open_fence(prefix)
    if open_fence is None:
        return prefix + notice

    fchar, flen = open_fence
    closing = f"\n{fchar * flen}"
    closing_bytes = len(closing.encode("utf-8"))
    reduced_budget = budget - closing_bytes
    if reduced_budget <= 0:
        return _utf8_truncate(text, max_bytes)

    prefix = _utf8_truncate(text, reduced_budget)
    rechecked = _find_open_fence(prefix)
    if rechecked is None:
        return prefix + notice

    fchar2, flen2 = rechecked
    closing2 = f"\n{fchar2 * flen2}"
    if len(prefix.encode("utf-8")) + len(closing2.encode("utf-8")) + notice_bytes <= max_bytes:
        return prefix + closing2 + notice
    return prefix + notice


def csv_safe_cell(value: object) -> str:
    """Serialize a CSV cell while neutralizing spreadsheet formula injection."""
    if value is None:
        return ""
    text = str(value)
    if text and text[0] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def export_findings_csv(findings: Sequence[Mapping[str, Any]]) -> str:
    """Export findings as UTF-8 BOM CSV with formula-injection neutralization on every cell."""
    if not findings:
        return "\ufeff"

    columns: list[str] = []
    seen: set[str] = set()
    for finding in findings:
        for key in finding:
            key_str = str(key)
            if key_str not in seen:
                seen.add(key_str)
                columns.append(key_str)

    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow([csv_safe_cell(col) for col in columns])
    for finding in findings:
        writer.writerow([csv_safe_cell(finding.get(col, "")) for col in columns])

    return "\ufeff" + buf.getvalue()


def _sanitize_slug_part(raw: str) -> str:
    normalized = unicodedata.normalize("NFC", raw)
    filtered = "".join(
        ch for ch in normalized if unicodedata.category(ch) not in {"Mn", "Cf", "Cc", "Cs"}
    )
    cleaned = _UNSAFE_FILENAME_RE.sub("_", filtered)
    while ".." in cleaned:
        cleaned = cleaned.replace("..", "_")
    cleaned = _MULTI_UNDERSCORE_RE.sub("_", cleaned)
    return cleaned.strip("._- ")


def safe_finding_filename(
    title: str,
    finding_id: str,
    *,
    max_bytes: int = 120,
    ext: str = ".md",
) -> str:
    """Build a traversal-safe, BiDi-stripped, UTF-8-byte-bounded finding filename."""
    clean_ext = _sanitize_slug_part(ext.lstrip("."))
    suffix_ext = f".{clean_ext}" if clean_ext else ""

    clean_id = _sanitize_slug_part(finding_id) or "finding"
    clean_title = _sanitize_slug_part(title)

    id_and_ext = f"{clean_id}{suffix_ext}"
    if max_bytes <= 0:
        return os.path.basename(id_and_ext)

    ext_bytes = len(suffix_ext.encode("utf-8"))
    if len(id_and_ext.encode("utf-8")) > max_bytes:
        id_budget = max(1, max_bytes - ext_bytes)
        clean_id = _utf8_truncate(clean_id, id_budget).rstrip("._- ") or "f"
        id_and_ext = f"{clean_id}{suffix_ext}"

    if not clean_title:
        return os.path.basename(id_and_ext)

    tail = f"-{id_and_ext}"
    tail_bytes = len(tail.encode("utf-8"))
    title_budget = max_bytes - tail_bytes
    if title_budget <= 0:
        return os.path.basename(id_and_ext)

    truncated_title = _utf8_truncate(clean_title, title_budget).rstrip("._- ")
    if not truncated_title:
        return os.path.basename(id_and_ext)

    candidate = f"{truncated_title}{tail}"
    result = os.path.basename(candidate)
    if result in {"", ".", ".."}:
        return os.path.basename(id_and_ext)
    return result
