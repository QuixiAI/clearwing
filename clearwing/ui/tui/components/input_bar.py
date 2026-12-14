"""User input bar widget for Clearwing TUI with history and slash-command completion."""

from __future__ import annotations

import json
from pathlib import Path

from textual import events
from textual.widgets import Input

SLASH_COMMANDS: tuple[str, ...] = (
    "/status",
    "/cost",
    "/model",
    "/pause",
    "/resume",
    "/cancel",
    "/transcript",
    "/btw",
    "/clear",
    "/help",
    "/quit",
)

_MAX_HISTORY = 200


class InputBar(Input):
    """User input bar at the bottom of the TUI."""

    DEFAULT_CSS = """
    InputBar {
        dock: bottom;
        height: 3;
        border: solid $primary;
    }
    """

    def __init__(self, history_path: Path | None = None, **kwargs):
        super().__init__(placeholder="Type a message or /command (Tab completes, Up/Down history)...", **kwargs)
        self._history_path = history_path
        self._history: list[str] = self._load_history()
        self._history_index: int = len(self._history)
        self._draft: str = ""

    def _load_history(self) -> list[str]:
        if self._history_path is None or not self._history_path.exists():
            return []
        try:
            data = json.loads(self._history_path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return [str(x) for x in data[-_MAX_HISTORY:]]
        except Exception:
            pass
        return []

    def _save_history(self) -> None:
        if self._history_path is None:
            return
        try:
            self._history_path.parent.mkdir(parents=True, exist_ok=True)
            self._history_path.write_text(
                json.dumps(self._history[-_MAX_HISTORY:]), encoding="utf-8"
            )
        except Exception:
            pass

    def _record_history(self, text: str) -> None:
        if not self._history or self._history[-1] != text:
            self._history.append(text)
            if len(self._history) > _MAX_HISTORY:
                self._history = self._history[-_MAX_HISTORY:]
            self._save_history()
        self._history_index = len(self._history)
        self._draft = ""

    def on_key(self, event: events.Key) -> None:
        if event.key == "up":
            if self._history:
                if self._history_index == len(self._history):
                    self._draft = self.value
                if self._history_index > 0:
                    self._history_index -= 1
                    self.value = self._history[self._history_index]
                    self.cursor_position = len(self.value)
            event.stop()
        elif event.key == "down":
            if self._history:
                if self._history_index < len(self._history) - 1:
                    self._history_index += 1
                    self.value = self._history[self._history_index]
                    self.cursor_position = len(self.value)
                elif self._history_index == len(self._history) - 1:
                    self._history_index = len(self._history)
                    self.value = self._draft
                    self.cursor_position = len(self.value)
            event.stop()
        elif event.key == "tab" and self.value.startswith("/"):
            prefix = self.value.strip().lower()
            matches = [cmd for cmd in SLASH_COMMANDS if cmd.startswith(prefix)]
            if len(matches) == 1:
                self.value = matches[0] + " "
                self.cursor_position = len(self.value)
                event.stop()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        text = event.value.strip()
        if text:
            self._record_history(text)
            self.app.submit_input(text)
            self.value = ""
