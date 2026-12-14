"""Module entry point for `python -m clearwing`."""

from __future__ import annotations

from clearwing.ui.cli import CLI


def main() -> None:
    CLI().run()


if __name__ == "__main__":
    main()
