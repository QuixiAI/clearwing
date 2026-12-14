"""Help screen modal for Clearwing TUI."""

from __future__ import annotations

from textual.binding import Binding
from textual.containers import Vertical
from textual.screen import ModalScreen
from textual.widgets import Static

HELP_TEXT = """\
[bold cyan]Clearwing TUI — Help[/bold cyan]

[bold]Keybindings[/bold]
  [yellow]Ctrl+P[/yellow]        Pause / Resume the agent
  [yellow]Ctrl+C / Esc[/yellow]  Interrupt current turn (press Ctrl+C twice to hard cancel)
  [yellow]Ctrl+O[/yellow]        Toggle Prompt (compact) vs Transcript (full) mode
  [yellow]Ctrl+Q[/yellow]        Quit the application
  [yellow]F1[/yellow]            Show this help screen
  [yellow]Up / Down[/yellow]     Navigate input history (PageUp/PageDown scrolls feed)
  [yellow]Tab[/yellow]           Autocomplete /slash commands

[bold]Slash Commands[/bold]
    [green]/status[/green]       Show current agent status, model, and queue depth
    [green]/cost[/green]         Show token usage and cost summary
    [green]/model [name][/green] Show or switch active LLM model live
    [green]/pause[/green]        Pause the agent before the next step
    [green]/resume[/green]       Resume a paused agent
    [green]/cancel[/green]       Cancel the currently running turn
    [green]/transcript[/green]   Toggle compact Prompt vs full Transcript view
    [green]/btw <q>[/green]      Ask a non-mutating side question
    [green]/clear[/green]        Clear the activity feed
    [green]/help[/green]         Open this help dialog
    [green]/quit[/green]         Quit the application

[bold]Activity Feed[/bold]
  [blue]Blue[/blue]        Informational messages
  [green]Green[/green]       Agent responses / completions
  [yellow]Yellow[/yellow]      Warnings and approval requests
  [red]Red[/red]         Errors
  [magenta]Magenta[/magenta]     Captured flags

[dim]Press Escape to close this dialog.[/dim]
"""


class HelpScreen(ModalScreen):
    """Modal screen that displays keybindings and usage information."""

    BINDINGS = [Binding("escape", "dismiss", "Close")]

    DEFAULT_CSS = """
    HelpScreen {
        align: center middle;
    }
    #help-dialog {
        width: 60;
        height: auto;
        max-height: 80%;
        border: thick $accent;
        padding: 1 2;
        background: $surface;
    }
    """

    def compose(self):
        with Vertical(id="help-dialog"):
            yield Static(HELP_TEXT)
