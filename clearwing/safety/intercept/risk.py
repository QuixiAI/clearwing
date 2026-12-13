"""Deterministic, stateless tool-call risk scoring."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from enum import Enum
from typing import Any


class RiskLevel(str, Enum):
    """Coarse risk classification derived from a numeric risk score."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass(frozen=True)
class RiskScore:
    """Result of evaluating static risk signals for a tool invocation."""

    score: int
    level: RiskLevel
    reasons: tuple[str, ...]


_KNOWN_TOOLS: frozenset[str] = frozenset(
    {
        "read_file",
        "read_text_file",
        "list_directory",
        "directory_tree",
        "search_files",
        "get_file_info",
        "grep",
        "glob",
        "find_files",
        "write_file",
        "edit_file",
        "create_file",
        "append_file",
        "delete_file",
        "remove_file",
        "move_file",
        "patch_file",
        "bash",
        "shell",
        "run_command",
        "execute_command",
        "exec_command",
        "terminal",
        "http_get",
        "http_post",
        "http_put",
        "http_patch",
        "http_delete",
        "http_request",
        "fetch",
        "curl",
        "nmap",
        "sqlmap",
        "ffuf",
        "nuclei",
        "nikto",
        "gobuster",
        "create_custom_tool",
        "connect_mcp_server",
        "write_skill",
        "save_skill",
        "execute_extra_tool",
        "mcp_call",
    }
)

_WRITE_TOOLS: frozenset[str] = frozenset(
    {
        "write_file",
        "edit_file",
        "create_file",
        "append_file",
        "delete_file",
        "remove_file",
        "move_file",
        "patch_file",
        "write_skill",
        "save_skill",
        "create_custom_tool",
    }
)

_MUTATING_HTTP_TOOLS: frozenset[str] = frozenset(
    {
        "http_post",
        "http_put",
        "http_patch",
        "http_delete",
    }
)

_MUTATING_HTTP_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_SCANNER_TOOLS: frozenset[str] = frozenset(
    {
        "nmap",
        "masscan",
        "sqlmap",
        "ffuf",
        "gobuster",
        "dirb",
        "dirbuster",
        "feroxbuster",
        "nikto",
        "nuclei",
        "hydra",
        "medusa",
        "wpscan",
        "wfuzz",
        "amass",
        "subfinder",
        "rustscan",
        "zmap",
        "msfconsole",
        "msfvenom",
    }
)

_DESTRUCTIVE_SHELL_RE = re.compile(
    r"(?i)"
    r"(?:"
    r"\brm\s+(?:-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|--recursive\s+--force|--force\s+--recursive)\b"
    r"|\bmkfs(?:\.[a-z0-9]+)?\b"
    r"|\bdd\s+[^\n]*\bof=/dev/"
    r"|\b(?:shred|wipefs|fdisk|parted)\b"
    r"|\b(?:shutdown|reboot|halt|poweroff)\b"
    r"|\binit\s+[06]\b"
    r"|\bdrop\s+(?:table|database|schema)\b"
    r"|\btruncate\s+table\b"
    r"|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"
    r"|\bchmod\s+-R\s+777\s+/(?:\s|$)"
    r"|\bchown\s+-R\s+\S+\s+/(?:\s|$)"
    r"|>\s*/dev/(?:sd[a-z]|nvme\d|hd[a-z])"
    r")"
)

_REVERSE_SHELL_RE = re.compile(
    r"(?i)"
    r"(?:"
    r"/dev/(?:tcp|udp)/"
    r"|\bbash\s+-i\s+>&"
    r"|\b(?:nc|ncat|netcat)\b[^\n]*\s-(?:e|c)\s"
    r"|\bsocat\b[^\n]*\bexec:"
    r"|\bmkfifo\b[^\n]*\b(?:nc|ncat|netcat|sh|bash)\b"
    r"|\bpython[0-9.]*\b[^\n]*\bsocket\b[^\n]*\bconnect\b"
    r"|\bperl[0-9.]*\b[^\n]*IO::Socket"
    r"|\bphp[0-9.]*\b[^\n]*\bfsockopen\b"
    r"|\bruby[0-9.]*\b[^\n]*-rsocket"
    r")"
)

_PRIVESC_RE = re.compile(
    r"(?i)"
    r"(?:"
    r"\b(?:sudo|doas|pkexec)\b"
    r"|(?:^|[;&|\s])su\s+(?:-|root|\w+)"
    r"|\bchmod\s+(?:[0-7]*[467][0-7]{3}|[ug]*\+s)\b"
    r"|\bsetcap\b"
    r"|\bvisudo\b"
    r"|\busermod\s+[^\n]*-a?G\b"
    r"|\bpasswd\b"
    r"|/etc/sudoers\b"
    r"|\b(?:nsenter|chroot)\b"
    r")"
)

_SECRET_READ_RE = re.compile(
    r"(?i)"
    r"(?:"
    r"/etc/(?:shadow|gshadow)\b"
    r"|/proc/[^/\s]+/environ\b"
    r"|\.ssh/id_[a-z0-9_]+"
    r"|\.ssh/authorized_keys\b"
    r"|\.aws/credentials\b"
    r"|\.kube/config\b"
    r"|(?:/|^)\.env(?:\.[a-z0-9_-]+)?(?:\b|$)"
    r"|\.netrc\b"
    r"|\.pgpass\b"
    r"|keys/secret\.key\b"
    r"|(?:^|[/\s\"'])(?:secret|private)\.key\b"
    r"|\bcredentials\.json\b"
    r"|\bsecrets\.ya?ml\b"
    r"|\b(?:db_dsn|database_dsn|\.dsn)\b"
    r")"
)

_EXFIL_RE = re.compile(
    r"(?i)"
    r"(?:"
    r"\bcurl\b[^\n]*(?:\s-(?:d|F|T)\b|\s--(?:data|data-binary|data-raw|form|upload-file)\b)"
    r"|\bwget\b[^\n]*--post-(?:data|file)\b"
    r"|\b(?:scp|rsync|sftp)\b"
    r"|\bbase64\b[^\n]*\|[^\n]*\b(?:curl|wget|nc|ncat)\b"
    r"|\btar\b[^\n]*\|[^\n]*\b(?:nc|ncat|curl|ssh)\b"
    r"|\b(?:nc|ncat)\b[^\n]*<\s*\S+"
    r")"
)

_SCANNER_CMD_RE = re.compile(
    r"(?i)\b(?:"
    r"nmap|masscan|sqlmap|ffuf|gobuster|dirb|dirbuster|feroxbuster|nikto|"
    r"nuclei|hydra|medusa|john|hashcat|wpscan|wfuzz|msfconsole|msfvenom|"
    r"amass|subfinder|rustscan|zmap|hping3|responder|bloodhound|"
    r"crackmapexec|netexec|evil-winrm|chisel|ligolo|proxychains"
    r")\b"
)

_SHELL_WRITE_RE = re.compile(
    r"(?:>>?|\btee\s|\bsed\s+-i\b|\b(?:cp|mv|install)\s)"
)

_SENSITIVE_PATH_RE = re.compile(
    r"(?i)"
    r"(?:"
    r"(?:^|[\s\"'=])(?:/etc/|/root/|/boot/|/sys/|/proc/|/dev/)"
    r"|(?:/|^)\.(?:ssh|aws|kube|gnupg)(?:/|\b)"
    r"|/var/run/docker\.sock\b"
    r"|keys/secret\.key\b"
    r")"
)

_MUTATING_CURL_RE = re.compile(
    r"(?i)\bcurl\b[^\n]*(?:-X|--request)\s+['\"]?(?:POST|PUT|PATCH|DELETE)['\"]?"
)


def _flatten_args_text(args: dict[str, Any]) -> str:
    """Produce a deterministic string representation of tool arguments."""
    if not args:
        return ""
    parts: list[str] = []
    for key in sorted(args):
        value = args[key]
        if isinstance(value, str):
            parts.append(value)
        else:
            parts.append(json.dumps(value, sort_keys=True, default=str))
    return "\n".join(parts)


def _is_unknown_or_mcp_tool(tool_name: str) -> bool:
    """Return True if the tool is an MCP tool or not in the known built-in set."""
    lowered = tool_name.lower()
    if lowered.startswith(("mcp_", "mcp:", "mcp__")):
        return True
    return lowered not in _KNOWN_TOOLS


def _has_mutating_http(tool_name: str, args: dict[str, Any], text: str) -> bool:
    """Detect mutating HTTP methods in tool name, method argument, or curl command."""
    if tool_name.lower() in _MUTATING_HTTP_TOOLS:
        return True
    method = args.get("method")
    if isinstance(method, str) and method.strip().upper() in _MUTATING_HTTP_METHODS:
        return True
    return bool(_MUTATING_CURL_RE.search(text))


def _level_for_score(score: int) -> RiskLevel:
    """Map numeric 0..100 score to RiskLevel."""
    if score >= 60:
        return RiskLevel.HIGH
    if score >= 30:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


def score_risk(tool_name: str, args: dict[str, Any]) -> RiskScore:
    """Compute a deterministic additive 0..100 risk score for a tool invocation."""
    text = _flatten_args_text(args)
    score = 0
    reasons: list[str] = []

    if _DESTRUCTIVE_SHELL_RE.search(text):
        score += 60
        reasons.append("destructive_shell_op")

    if _REVERSE_SHELL_RE.search(text):
        score += 60
        reasons.append("reverse_shell")

    if _PRIVESC_RE.search(text):
        score += 40
        reasons.append("privilege_escalation")

    if _SECRET_READ_RE.search(text):
        score += 40
        reasons.append("secret_read")

    if _EXFIL_RE.search(text):
        score += 40
        reasons.append("exfiltration")

    if tool_name.lower() in _SCANNER_TOOLS or _SCANNER_CMD_RE.search(text):
        score += 30
        reasons.append("scanner_tool")

    if tool_name.lower() in _WRITE_TOOLS or _SHELL_WRITE_RE.search(text):
        score += 15
        reasons.append("file_write")

    if _SENSITIVE_PATH_RE.search(text):
        score += 40
        reasons.append("sensitive_path")

    if _has_mutating_http(tool_name, args, text):
        score += 30
        reasons.append("mutating_http_method")

    if _is_unknown_or_mcp_tool(tool_name) and score < 30:
        score = 30
        reasons.append("unknown_or_mcp_floor")

    clamped = max(0, min(100, score))
    return RiskScore(score=clamped, level=_level_for_score(clamped), reasons=tuple(reasons))
