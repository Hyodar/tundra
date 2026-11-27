"""Terminal styling: ANSI color when writing to a TTY, plain text otherwise.

Respects ``NO_COLOR`` (https://no-color.org/), ``FORCE_COLOR``, ``TERM=dumb``, and
``TUNDRAVM_COLOR=0`` so piped output, logs, tests and ``--json`` stay clean plain text.
"""

from __future__ import annotations

import os
from typing import TextIO

_RESET = "\x1b[0m"
_BOLD = "\x1b[1m"
_DIM = "\x1b[2m"
_RED = "\x1b[31m"
_GREEN = "\x1b[32m"
_YELLOW = "\x1b[33m"
_CYAN = "\x1b[36m"


def enabled(stream: TextIO | None) -> bool:
    """Whether ANSI color should be emitted on *stream*."""
    if os.environ.get("NO_COLOR") or os.environ.get("TUNDRAVM_COLOR") == "0":
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    force = os.environ.get("FORCE_COLOR", "")
    if force and force != "0":
        return True
    if stream is None:
        return False
    isatty = getattr(stream, "isatty", None)
    return bool(callable(isatty) and isatty())


def _wrap(text: str, *codes: str, color: bool) -> str:
    if not color or not text:
        return text
    return f"{''.join(codes)}{text}{_RESET}"


def bold(text: str, *, color: bool) -> str:
    return _wrap(text, _BOLD, color=color)


def dim(text: str, *, color: bool) -> str:
    return _wrap(text, _DIM, color=color)


def red(text: str, *, color: bool) -> str:
    return _wrap(text, _BOLD, _RED, color=color)


def green(text: str, *, color: bool) -> str:
    return _wrap(text, _GREEN, color=color)


def yellow(text: str, *, color: bool) -> str:
    return _wrap(text, _YELLOW, color=color)


def cyan(text: str, *, color: bool) -> str:
    return _wrap(text, _CYAN, color=color)


def style_verdict(verdict: str, *, color: bool) -> str:
    """Color a ``doctor`` verdict word."""
    if verdict == "ready":
        return green(verdict, color=color)
    if verdict == "blocked":
        return red(verdict, color=color)
    if verdict == "optional":
        return dim(verdict, color=color)
    return yellow(verdict, color=color)


def style_check_output(text: str, *, color: bool) -> str:
    """Apply subtle severity colors to ``tundravm check`` text output."""
    if not color:
        return text
    styled: list[str] = []
    for line in text.splitlines():
        if line.startswith("error "):
            styled.append(red("error", color=True) + line[len("error") :])
        elif line.startswith("warning "):
            styled.append(yellow("warning", color=True) + line[len("warning") :])
        elif line.startswith("info "):
            styled.append(cyan("info", color=True) + line[len("info") :])
        elif line.startswith("    hint"):
            styled.append("    " + cyan("hint", color=True) + line[len("    hint") :])
        elif line.startswith("    at:"):
            styled.append(dim(line, color=True))
        else:
            styled.append(line)
    return "\n".join(styled)


def style_show_output(text: str, *, color: bool) -> str:
    """Bold top-level section headers in ``tundravm show`` output."""
    if not color:
        return text
    lines = text.splitlines()
    if not lines:
        return text
    out = [bold(lines[0], color=True)]
    for line in lines[1:]:
        if line and not line.startswith(" ") and line.endswith(":"):
            out.append(bold(line, color=True))
        else:
            out.append(line)
    return "\n".join(out)


__all__ = [
    "bold",
    "cyan",
    "dim",
    "enabled",
    "green",
    "red",
    "style_check_output",
    "style_show_output",
    "style_verdict",
    "yellow",
]
