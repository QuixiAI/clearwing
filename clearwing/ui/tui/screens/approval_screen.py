"""Approval modal screen for Clearwing TUI (allow / deny / redirect)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Static


@dataclass(frozen=True)
class ApprovalDecision:
    """Operator decision returned from ApprovalScreen."""

    action: str  # "allow" | "deny" | "redirect"
    reason: str = ""
    redirect_args: dict[str, Any] | None = None

    @property
    def approved(self) -> bool:
        return self.action in ("allow", "redirect")


class ApprovalScreen(ModalScreen[ApprovalDecision]):
    """Modal dialog for tool execution approvals with optional argument redirect."""

    BINDINGS = [
        Binding("y", "allow", "Allow"),
        Binding("n", "deny", "Deny"),
        Binding("escape", "deny", "Deny"),
    ]

    DEFAULT_CSS = """
    ApprovalScreen {
        align: center middle;
    }
    #approval-dialog {
        width: 76;
        height: auto;
        max-height: 85%;
        border: thick $warning;
        padding: 1 2;
        background: $surface;
    }
    #approval-prompt {
        margin-bottom: 1;
    }
    #redirect-input {
        margin-bottom: 1;
    }
    #approval-buttons {
        height: auto;
        align: center middle;
    }
    #approval-buttons Button {
        margin: 0 1;
    }
    """

    def __init__(self, prompt: str, *, initial_args: dict[str, Any] | None = None) -> None:
        super().__init__()
        self._prompt = prompt
        self._initial_args = initial_args

    def compose(self) -> ComposeResult:
        initial_json = json.dumps(self._initial_args) if self._initial_args else ""
        with Vertical(id="approval-dialog"):
            yield Static("[bold yellow]APPROVAL REQUIRED[/bold yellow]", id="approval-title")
            yield Static(self._prompt, id="approval-prompt")
            yield Input(
                value=initial_json,
                placeholder="Optional: JSON replacement args (Redirect) or denial reason...",
                id="redirect-input",
            )
            with Horizontal(id="approval-buttons"):
                yield Button("Allow (y)", id="allow", variant="success")
                yield Button("Redirect", id="redirect", variant="warning")
                yield Button("Deny (n)", id="deny", variant="error")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        raw = self.query_one("#redirect-input", Input).value.strip()
        if event.button.id == "allow":
            self.dismiss(ApprovalDecision(action="allow"))
        elif event.button.id == "redirect":
            parsed: dict[str, Any] | None = None
            if raw:
                try:
                    loaded = json.loads(raw)
                    if isinstance(loaded, dict):
                        parsed = loaded
                except json.JSONDecodeError:
                    parsed = {"command": raw}
            self.dismiss(ApprovalDecision(action="redirect", redirect_args=parsed))
        else:
            self.dismiss(ApprovalDecision(action="deny", reason=raw))

    def action_allow(self) -> None:
        self.dismiss(ApprovalDecision(action="allow"))

    def action_deny(self) -> None:
        raw = self.query_one("#redirect-input", Input).value.strip()
        self.dismiss(ApprovalDecision(action="deny", reason=raw))
