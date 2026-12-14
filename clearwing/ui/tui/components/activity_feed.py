"""Scrollable activity feed widget for Clearwing TUI."""

from __future__ import annotations

from rich.panel import Panel
from rich.text import Text
from textual.widgets import RichLog

from .tool_renderers import render_tool_result

_COLLAPSIBLE_TOOLS = frozenset(
    {
        "read_source_file",
        "grep_source",
        "list_files",
        "search_files",
        "load_skills",
        "query_scan_history",
    }
)


class ActivityFeed(RichLog):
    """Scrollable agent activity feed with color-coded messages and Prompt/Transcript modes."""

    def __init__(self, **kwargs):
        super().__init__(auto_scroll=True, wrap=True, **kwargs)
        self.transcript_mode: bool = False
        self._collapsed_tool_count: int = 0
        self._collapsed_tool_names: list[str] = []
        self._stream_buffer: list[str] = []

    def _flush_collapsed_tools(self) -> None:
        if self._collapsed_tool_count > 0:
            unique = ", ".join(dict.fromkeys(self._collapsed_tool_names))
            self.write(
                Text(
                    f"  … {self._collapsed_tool_count} read/search tool call(s) ({unique}) "
                    "[Ctrl+O for full transcript]",
                    style="dim cyan",
                )
            )
            self._collapsed_tool_count = 0
            self._collapsed_tool_names.clear()

    def set_transcript_mode(self, enabled: bool) -> None:
        """Toggle between compact Prompt mode and expanded Transcript mode."""
        self._flush_collapsed_tools()
        self.transcript_mode = enabled
        mode_label = "TRANSCRIPT (full)" if enabled else "PROMPT (compact)"
        self.write(Text(f"[View switched to {mode_label}]", style="dim magenta"))

    def add_stream_delta(self, delta: str) -> None:
        """Buffer streaming text deltas and flush on newlines for smooth live output."""
        if not delta:
            return
        self._flush_collapsed_tools()
        self._stream_buffer.append(delta)
        joined = "".join(self._stream_buffer)
        if "\n" in joined:
            lines = joined.split("\n")
            for line in lines[:-1]:
                self.write(Text(line, style="green"))
            self._stream_buffer = [lines[-1]] if lines[-1] else []

    def flush_stream(self) -> bool:
        """Flush any remaining buffered stream text; returns True if anything was flushed."""
        if not self._stream_buffer:
            return False
        remaining = "".join(self._stream_buffer)
        self._stream_buffer.clear()
        if remaining:
            self.write(Text(remaining, style="green"))
            return True
        return False

    def add_message(self, content: str, msg_type: str = "info") -> None:
        """Add a message with color based on type."""
        self._flush_collapsed_tools()
        color_map = {
            "info": "blue",
            "success": "green",
            "warning": "yellow",
            "error": "red",
            "flag": "magenta",
        }
        color = color_map.get(msg_type, "white")
        self.write(Text(content, style=color))

    def add_tool_start(self, tool_name: str, data: dict) -> None:
        """Add a tool-start indicator to the feed."""
        if not self.transcript_mode and tool_name in _COLLAPSIBLE_TOOLS:
            self._collapsed_tool_count += 1
            self._collapsed_tool_names.append(tool_name)
            return
        self._flush_collapsed_tools()
        if tool_name == "read_source_file" and isinstance(data, dict):
            file = data.get("file", "?")
            start = data.get("start_line", 1)
            end = data.get("end_line", -1)
            range_str = f":{start}-{end}" if end != -1 else f":{start}"
            hunter = data.get("hunter_target", "")
            prefix = f"[{hunter}] " if hunter else ""
            self.write(Text(f"  {prefix}reading {file}{range_str}", style="dim cyan"))
        else:
            self.write(Text(f">>> Running: {tool_name}", style="dim cyan"))

    def add_tool_result(self, tool_name: str, data: dict) -> None:
        """Add a rendered tool result to the feed."""
        if not self.transcript_mode and tool_name in _COLLAPSIBLE_TOOLS:
            return
        self._flush_collapsed_tools()
        rendered = render_tool_result(tool_name, data)
        self.write(rendered)

    def add_asset_discovered(self, payload: dict) -> None:
        """Render an ASM asset discovery notification."""
        self._flush_collapsed_tools()
        scope = payload.get("scope", "default")
        asset = payload.get("asset", payload.get("value", "?"))
        atype = payload.get("asset_type", "asset")
        self.write(Text(f"[ASM:{scope}] Discovered {atype}: {asset}", style="cyan"))

    def add_validation(self, payload: dict) -> None:
        """Add a compact 4-axis validation summary."""
        fid = payload.get("finding_id", "?")
        axes = payload.get("axes", {})
        parts = [f"{ax}:{'pass' if v else 'fail'}" for ax, v in axes.items()]
        axes_str = " ".join(parts) if parts else "no axes"
        outcome = "advanced" if payload.get("advance") else "rejected"
        sev = payload.get("severity") or "n/a"
        self.write(Text(
            f"[VALIDATOR] {fid}: {axes_str} \u2192 {outcome} (severity={sev})",
            style="bold cyan" if payload.get("advance") else "dim yellow",
        ))

    def add_finding(self, finding: dict) -> None:
        """Add a finding banner to the feed."""
        severity = finding.get("severity", "info")
        sev_style = {
            "critical": "bold red",
            "high": "red",
            "medium": "yellow",
            "low": "cyan",
            "info": "dim white",
        }.get(severity, "white")
        file = finding.get("file", "?")
        line = finding.get("line_number", "?")
        desc = (finding.get("description") or "")[:120]
        panel = Panel(
            Text(f"{file}:{line}\n{desc}", style=sev_style),
            title=f"FINDING [{severity.upper()}]",
            border_style=sev_style,
        )
        self.write(panel)

    def add_flag(self, flag: str, context: str) -> None:
        """Add a prominent flag-found banner to the feed."""
        panel = Panel(
            Text(f"{flag}", style="bold magenta"),
            title="FLAG FOUND",
            border_style="magenta",
            subtitle=context[:50] if context else None,
        )
        self.write(panel)
