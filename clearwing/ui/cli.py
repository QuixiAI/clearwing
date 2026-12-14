"""Command-line interface for Clearwing.

This module provides the thin dispatcher; each subcommand lives in its own
module under ``clearwing.ui.commands``.
"""

from __future__ import annotations

import argparse
import logging
from typing import TYPE_CHECKING

from rich.console import Console

from clearwing import __version__

from .commands import ALL_COMMANDS

if TYPE_CHECKING:
    from ..core import Config, CoreEngine

logger = logging.getLogger(__name__)


class CLI:
    """Command-line interface for Clearwing."""

    def __init__(self):
        self.console = Console()
        self._config: Config | None = None
        self._engine: CoreEngine | None = None

    @property
    def config(self) -> Config:
        """Load the interactive configuration when a command needs it."""
        if self._config is None:
            from ..core import Config

            self._config = Config()
        return self._config

    @property
    def engine(self) -> CoreEngine:
        """Construct the core engine when a command needs it."""
        if self._engine is None:
            from ..core import CoreEngine

            self._engine = CoreEngine(self.config)
        return self._engine

    def run(self, args: list | None = None) -> None:
        """Run the CLI."""
        parser = self._create_parser()
        parsed_args = parser.parse_args(args)

        # Dispatch to the matching command module. A module's base name
        # matches the subcommand it registers; command modules may also
        # declare an `ALIASES` tuple so `clearwing init` can route to
        # `setup`, etc.
        for cmd_module in ALL_COMMANDS:
            cmd_name = cmd_module.__name__.rsplit(".", 1)[-1]
            aliases = getattr(cmd_module, "ALIASES", ())
            if parsed_args.command == cmd_name or parsed_args.command in aliases:
                cmd_module.handle(self, parsed_args)
                return

        parser.print_help()

    def _create_parser(self) -> argparse.ArgumentParser:
        """Create argument parser with grouped subcommand help."""
        epilog = (
            "command groups:\n"
            "  Setup & Diagnostics:       setup (init), doctor, config, models, prestage\n"
            "  Interactive & Autonomous:  interactive, operate, webui, sessions, mcp\n"
            "  Scanning & ASM:            scan, asm, parallel, tool\n"
            "  SourceHunt & Disclosure:   sourcehunt, campaign, remediate, disclose, report, history, graph, visualize\n"
            "  Benchmarks & CI:           bench, eval, ci\n"
            "\n"
            "Run `clearwing <command> --help` for command-specific options."
        )
        parser = argparse.ArgumentParser(
            prog="clearwing",
            description="Clearwing - Autonomous Security Assessment, SourceHunt & Exploitation Platform",
            epilog=epilog,
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        parser.add_argument(
            "-V",
            "--version",
            action="version",
            version=f"clearwing {__version__}",
        )

        subparsers = parser.add_subparsers(dest="command", help="Available commands")

        for cmd_module in ALL_COMMANDS:
            cmd_module.add_parser(subparsers)

        return parser
