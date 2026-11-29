"""Terminal styling: ANSI color when writing to a TTY or requested via ``--color``.

Respects ``--color=auto|always|never``, ``NO_COLOR`` (https://no-color.org/),
``FORCE_COLOR``, ``TERM=dumb``, and ``TUNDRAVM_COLOR=0`` so piped output, logs, tests,
and ``--json`` stay clean plain text unless explicitly forced.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Literal, TextIO

ColorMode = Literal["auto", "always", "never"]
COLOR_MODES: tuple[ColorMode, ...] = ("auto", "always", "never")

_MODE: ContextVar[ColorMode] = ContextVar("tundravm_color_mode", default="auto")

_RESET = "\x1b[0m"
_BOLD = "\x1b[1m"
_DIM = "\x1b[2m"
_RED = "\x1b[31m"
_GREEN = "\x1b[32m"
_YELLOW = "\x1b[33m"
_CYAN = "\x1b[36m"

_SUBSECTION = re.compile(r"^(  [A-Z][^:]*:)(.*)$")
_FIREWALL_ROW = re.compile(r"^(    )(in|out|deny)(\s+.*)$")
_SUMMARY_ROW = re.compile(r"^(\d+) errors?, (\d+) warnings?")
_BUILT_INTO = re.compile(r"^Built into (\S+)(?:, beyond (\S+))?:$")
_BUILD_HEAD = re.compile(r"^(build \S+  \S+ )(\S+)( \(\w+\))$")
_PROFILE_ROW = re.compile(r"^([+-] profile )(\S+)(.*)$")
_MEASURED_HEAD = re.compile(r"^(\S+/\S+  \S+  )(\w+)$")
_REGISTER_ROW = re.compile(r"^  ([A-Z][A-Z0-9]*)(\s+)(.*)$")


@contextmanager
def mode(choice: ColorMode) -> Iterator[None]:
    """Temporarily force color *choice* (``auto``, ``always``, or ``never``)."""
    token = _MODE.set(choice)
    try:
        yield
    finally:
        _MODE.reset(token)


def enabled(stream: TextIO | None) -> bool:
    """Whether ANSI color should be emitted on *stream*."""
    current = _MODE.get()
    if current == "always":
        return True
    if current == "never":
        return False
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


def plain_red(text: str, *, color: bool) -> str:
    return _wrap(text, _RED, color=color)


def green(text: str, *, color: bool) -> str:
    return _wrap(text, _GREEN, color=color)


def yellow(text: str, *, color: bool) -> str:
    return _wrap(text, _YELLOW, color=color)


def cyan(text: str, *, color: bool) -> str:
    return _wrap(text, _CYAN, color=color)


def profile(text: str, *, color: bool) -> str:
    """A profile name wherever output names one: bold yellow."""
    return _wrap(text, _BOLD, _YELLOW, color=color)


def _built_into(line: str) -> str | None:
    """A ``Built into <profile>[, beyond <parent>]:`` heading, its profile names styled."""
    found = _BUILT_INTO.match(line)
    if not found:
        return None
    name, parent = found.group(1), found.group(2)
    beyond = "" if parent is None else bold(", beyond ", color=True) + profile(parent, color=True)
    return (
        bold("Built into ", color=True) + profile(name, color=True) + beyond + bold(":", color=True)
    )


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
    """Apply severity colors to ``tundravm check`` text output."""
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
        elif line.startswith("note:"):
            styled.append(dim(line, color=True))
        elif line.startswith("    hint"):
            styled.append("    " + cyan("hint", color=True) + line[len("    hint") :])
        elif line.startswith("    at:"):
            styled.append(dim(line, color=True))
        elif line == "no findings":
            styled.append(green(line, color=True))
        elif match := _SUMMARY_ROW.match(line):
            errors, warnings = int(match.group(1)), int(match.group(2))
            if errors:
                styled.append(red(line, color=True))
            elif warnings:
                styled.append(yellow(line, color=True))
            else:
                styled.append(green(line, color=True))
        else:
            styled.append(line)
    return "\n".join(styled)


def style_show_output(text: str, *, color: bool) -> str:
    """Style headings, subsections, and firewall directions in ``tundravm show`` output."""
    if not color:
        return text
    lines = text.splitlines()
    if not lines:
        return text
    if head := _BUILD_HEAD.match(lines[0]):
        out = [
            bold(head.group(1), color=True)
            + profile(head.group(2), color=True)
            + bold(head.group(3), color=True)
        ]
    else:
        out = [bold(lines[0], color=True)]
    in_firewall = in_profiles = False
    for index, line in enumerate(lines[1:], start=1):
        if index == 1 and line and not line.startswith(" ") and not line.endswith(":"):
            out.append(dim(line, color=True))
            continue
        if line and not line.startswith(" ") and line.endswith(":"):
            in_firewall = False
            in_profiles = line.startswith("Profiles")
            out.append(_built_into(line) or bold(line, color=True))
        elif in_profiles and line.startswith("  ") and not line.startswith("   "):
            name, _, rest = line[2:].partition(" ")
            out.append(f"  {profile(name, color=True)} {rest}")
        elif sub := _SUBSECTION.match(line):
            label, rest = sub.group(1), sub.group(2)
            in_firewall = label.startswith("  Firewall")
            out.append(f"  {cyan(label[2:], color=True)}{rest}")
        elif in_firewall and (fw := _FIREWALL_ROW.match(line)):
            indent, direction, rest = fw.group(1), fw.group(2), fw.group(3)
            paint = {"in": green, "out": yellow, "deny": plain_red}[direction]
            out.append(f"{indent}{paint(direction, color=True)}{rest}")
        else:
            if not line:
                in_firewall = in_profiles = False
            out.append(line)
    return "\n".join(out)


def _style_inline_diff(rest: str) -> str:
    """Color inline ``+item`` / ``-item`` tokens on compact diff summary lines."""
    parts: list[str] = []
    for token in rest.split(" "):
        if token.startswith("+") and len(token) > 1:
            parts.append(green(token, color=True))
        elif token.startswith("-") and len(token) > 1:
            parts.append(plain_red(token, color=True))
        else:
            parts.append(token)
    return " ".join(parts)


def style_diff_output(text: str, *, color: bool) -> str:
    """Style ``tundravm show --diff`` output with bold headings, green ``+``, red ``-``."""
    if not color:
        return text
    lines = text.splitlines()
    if not lines:
        return text
    head = lines[0]
    if head.endswith(": no difference"):
        prefix = head.removesuffix(": no difference")
        out = [f"{bold(prefix, color=True)}{dim(': no difference', color=True)}"]
    else:
        out = [bold(head, color=True)]
    for line in lines[1:]:
        stripped = line.lstrip(" ")
        indent = line[: len(line) - len(stripped)]
        if row := _PROFILE_ROW.match(stripped):
            paint = green if stripped[0] == "+" else plain_red
            sign, name, rest = row.group(1), row.group(2), row.group(3)
            styled = paint(sign, color=True) + profile(name, color=True) + paint(rest, color=True)
            out.append(f"{indent}{styled}")
        elif stripped.startswith("+ "):
            out.append(f"{indent}{green(stripped, color=True)}")
        elif stripped.startswith("- "):
            out.append(f"{indent}{plain_red(stripped, color=True)}")
        elif line.startswith("base "):
            out.append(yellow(line, color=True))
        elif line and not line.startswith(" ") and line.endswith(":"):
            out.append(_built_into(line) or bold(line, color=True))
        elif sub := _SUBSECTION.match(line):
            label, rest = sub.group(1), sub.group(2)
            out.append(f"  {cyan(label[2:], color=True)}{_style_inline_diff(rest)}")
        elif indent == "  " and stripped and stripped[0].isupper():
            out.append(f"  {cyan(stripped, color=True)}")
        else:
            out.append(line)
    return "\n".join(out)


def style_measurements_output(text: str, *, color: bool) -> str:
    """Style ``tundravm show BUILD --measurements``: a bold record head with its state
    (green ``predicted``), cyan register names, yellow ``unknown``, dim tool and RTMR3 notes."""
    if not color:
        return text
    out: list[str] = []
    for line in text.splitlines():
        if head := _MEASURED_HEAD.match(line):
            state = head.group(2)
            paint = green if state == "predicted" else yellow
            out.append(bold(head.group(1), color=True) + paint(state, color=True))
        elif line.startswith("  tool "):
            out.append(dim(line, color=True))
        elif row := _REGISTER_ROW.match(line):
            name, gap, rest = row.group(1), row.group(2), row.group(3)
            if rest.startswith("unknown:"):
                rest = yellow("unknown:", color=True) + rest[len("unknown:") :]
            elif rest.startswith("outside the policy:"):
                rest = dim(rest, color=True)
            out.append(f"  {cyan(name, color=True)}{gap}{rest}")
        elif line.startswith("  "):
            out.append(f"  {yellow(line[2:], color=True)}")
        else:
            out.append(line)
    return "\n".join(out)


__all__ = [
    "COLOR_MODES",
    "ColorMode",
    "bold",
    "cyan",
    "dim",
    "enabled",
    "green",
    "mode",
    "plain_red",
    "red",
    "profile",
    "style_check_output",
    "style_diff_output",
    "style_measurements_output",
    "style_show_output",
    "style_verdict",
    "yellow",
]
