"""Render ``--color always`` CLI output as the README's terminal-card SVG.

    tundravm doctor --color always | python scripts/cli_svg.py "tundravm doctor" > docs/cli.svg

The title is the command the card shows. Lines longer than :data:`COLUMNS` wrap as a
terminal of that width would, continuing under the line's value column; a wrapped span
keeps its color. The palette is the docs' dark theme, one fill per SGR color.
"""

from __future__ import annotations

import html
import re
import sys
from dataclasses import dataclass

PITCH = 18.5
TOP = 59
WIDTH = 820
COLUMNS = 108
CONTINUATION = 9
DEFAULT = "#e2e8f0"
BOLD_DEFAULT = "#f8fafc"
DIM = "#64748b"
COLORS = {31: "#f87171", 32: "#4ade80", 33: "#fbbf24", 36: "#22d3ee"}
SGR = re.compile(r"\x1b\[([0-9;]*)m")
WEIGHT = ' font-weight="700"'


@dataclass(frozen=True, slots=True)
class Span:
    text: str
    fill: str
    bold: bool


def spans(line: str) -> list[Span]:
    """The styled runs of one line of ANSI text."""
    out: list[Span] = []
    bold = dim = False
    color: int | None = None
    pos = 0

    def fill() -> str:
        if color is not None:
            return COLORS[color]
        if dim:
            return DIM
        return BOLD_DEFAULT if bold else DEFAULT

    for match in SGR.finditer(line):
        if match.start() > pos:
            out.append(Span(line[pos : match.start()], fill(), bold))
        for code in (match.group(1) or "0").split(";"):
            n = int(code or 0)
            if n == 0:
                bold = dim = False
                color = None
            elif n == 1:
                bold = True
            elif n == 2:
                dim = True
            elif n in COLORS:
                color = n
        pos = match.end()
    if pos < len(line):
        out.append(Span(line[pos:], fill(), bold))
    return out


def wrap(line: list[Span]) -> list[list[Span]]:
    """*line* as the rows a :data:`COLUMNS`-wide terminal shows, broken at spaces."""
    plain = "".join(span.text for span in line)
    if len(plain) <= COLUMNS:
        return [line]
    indent = " " * (len(plain) - len(plain.lstrip(" ")) + CONTINUATION)
    rows: list[list[Span]] = [[]]
    column = 0
    for span in line:
        text = span.text
        while column + len(text) > COLUMNS:
            cut = text.rfind(" ", 0, COLUMNS - column)
            if cut <= 0:
                cut = COLUMNS - column
            rows[-1].append(Span(text[:cut], span.fill, span.bold))
            text = text[cut:].lstrip(" ")
            rows.append([Span(indent, DEFAULT, False)])
            column = len(indent)
        if text:
            rows[-1].append(Span(text, span.fill, span.bold))
            column += len(text)
    return rows


def render(title: str, text: str) -> str:
    """The SVG card titled *title* showing the ANSI *text*."""
    rows: list[str] = []
    y = TOP - PITCH
    for line in text.rstrip("\n").split("\n"):
        if not line.strip():
            y += PITCH
            continue
        for row in wrap(spans(line)):
            y += PITCH
            parts = "".join(
                f'<tspan fill="{span.fill}"{WEIGHT if span.bold else ""}>'
                f"{html.escape(span.text, quote=False)}</tspan>"
                for span in row
            )
            shown = int(y) if float(y).is_integer() else y
            rows.append(f'  <text x="22" y="{shown}" xml:space="preserve">{parts}</text>')
    height = round(y + 21.5)
    head = (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {height}" width="{WIDTH}" '
        f'height="{height}" role="img" aria-label="{html.escape(title)}">\n'
        "  <defs>\n"
        '    <linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%">\n'
        '      <stop offset="0%" stop-color="#060d1a"/>\n'
        '      <stop offset="100%" stop-color="#0a1628"/>\n'
        "    </linearGradient>\n"
        "  </defs>\n"
        "  <style>\n"
        "    text { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "
        '"Liberation Mono", "Courier New", monospace; font-size: 12.2px; }\n'
        "  </style>\n"
        f'  <rect x="0.5" y="0.5" width="{WIDTH - 1}" height="{height - 1}" rx="10" '
        'fill="url(#bg)" stroke="#1e293b" stroke-width="1"/>\n'
        f'  <path d="M 1 34 H {WIDTH - 1}" stroke="#1e293b" stroke-width="1"/>\n'
        '  <circle cx="18" cy="17" r="4.5" fill="#334155"/>\n'
        '  <circle cx="33" cy="17" r="4.5" fill="#334155"/>\n'
        '  <circle cx="48" cy="17" r="4.5" fill="#334155"/>\n'
        f'  <text x="68" y="21" fill="#94a3b8" font-weight="600">{html.escape(title)}</text>\n'
    )
    return head + "\n".join(rows) + "\n</svg>\n"


def main() -> None:
    sys.stdout.write(render(sys.argv[1], sys.stdin.read()))


if __name__ == "__main__":
    main()
