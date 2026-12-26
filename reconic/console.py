"""Shared console, banner and logging helpers.

A single Rich console instance is reused across the whole run so that progress
output, tables and the final report stay visually consistent. The banner is a
static ASCII block (no runtime figlet dependency) to keep start-up instant and
the dependency surface small.
"""

from __future__ import annotations

import sys

from rich.console import Console
from rich.theme import Theme

from reconic import __version__

_THEME = Theme(
    {
        "info": "cyan",
        "good": "bold green",
        "warn": "yellow",
        "bad": "bold red",
        "muted": "grey62",
        "accent": "bold blue",
    }
)

# `record=True` lets the HTML/report layer capture everything printed.
console = Console(theme=_THEME, record=True)
# Status and progress noise goes to stderr so that `--silent` stdout stays
# pipe-clean for chaining into other tools.
err_console = Console(theme=_THEME, stderr=True)

_BANNER = r"""
 ____  ____  ___  ___  _  _  ___  ___
(  _ \( ___)/ __)/ __)( \( )(_ _)/ __)
 )   / )__)( (__( (__  )  (  _)(_( (__
(_)\_)(____)\___)\___)(_)\_)(____)\___)
"""


def show_banner() -> None:
    """Print the banner once, to stderr, unless output is being piped."""
    err_console.print(f"[accent]{_BANNER}[/accent]")
    err_console.print(
        f"  [muted]stealth-first attack surface intelligence[/muted]  "
        f"[accent]v{__version__}[/accent]\n"
    )


def die(message: str, code: int = 1) -> None:
    """Print a fatal error to stderr and exit."""
    err_console.print(f"[bad]error:[/bad] {message}")
    sys.exit(code)
