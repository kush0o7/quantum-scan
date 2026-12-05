"""Short coloured terminal summary. Never prints snippets (keeps secrets out of CI logs)."""

from __future__ import annotations

import os
import re
import shlex
import sys

from rich.console import Console
from rich.markup import escape as _rich_escape

from quantum_scan.models import Finding, ScanResult, Severity
from quantum_scan.scoring import (
    accepted_summary,
    findings_summary,
    grade,
    meaning,
    no_code_message,
    score,
    top_fixes,
)

MAX_ROWS = 15
MAX_NOTES = 5
_STYLE = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}
_GRADE_STYLE = {"A": "green", "B": "green", "C": "yellow", "D": "red", "F": "bold red"}


_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")


def escape(text: str) -> str:
    """Make scanned text safe to print: no rich markup, no terminal control codes.

    File names come from the repository being scanned, so they are untrusted: an ESC byte
    in a name could clear the screen or fake a hyperlink. Control and bidi characters are
    shown as visible `\\x1b`-style text instead.
    """
    visible = _CONTROL_CHARS.sub(lambda m: f"\\x{ord(m.group()):02x}", text)
    return _rich_escape(visible)


def open_command(report_path: str, platform: str | None = None) -> str:
    """The command that opens the report on this OS."""
    platform = platform or sys.platform
    if platform == "darwin":
        return f"open {shlex.quote(report_path)}"
    if platform.startswith("win"):
        return f'start "" "{report_path}"'
    return f"xdg-open {shlex.quote(report_path)}"


def first_sentence(text: str, limit: int = 80) -> str:
    """First sentence of a message, shortened to `limit` characters."""
    flat = " ".join(text.split())
    end = flat.find(". ")
    sentence = flat[: end + 1] if end != -1 else flat
    if len(sentence) > limit:
        sentence = sentence[: limit - 1].rstrip() + "…"
    return sentence


def _clip(text: str, width: int, *, keep_end: bool = False) -> str:
    if len(text) <= width:
        return text
    return "…" + text[-(width - 1) :] if keep_end else text[: width - 1] + "…"


def _details(console: Console, findings: list[Finding]) -> None:
    """Compact table, built by hand so rows never wrap and never end in spaces."""
    ordered = sorted(findings, key=lambda f: (-f.severity.rank, f.location.path, f.location.line))
    rows = [(f.severity, f"{f.location.path}:{f.location.line}", f.message) for f in ordered]
    shown = rows[:MAX_ROWS]
    risk_w = max(len("Risk"), *(len(sev.value) for sev, _, _ in shown))
    where_w = min(max(len("Where"), *(len(w) for _, w, _ in shown)), max(20, console.width // 2))
    what_w = max(10, console.width - risk_w - where_w - 4)
    console.print(f"[bold]{'Risk':<{risk_w}}  {'Where':<{where_w}}  What[/]")
    for sev, where, message in shown:
        console.print(
            f"[{_STYLE[sev]}]{sev.value:<{risk_w}}[/]  "
            f"{escape(_clip(where, where_w, keep_end=True).ljust(where_w))}  "
            f"{escape(_clip(first_sentence(message, what_w), what_w))}",
            soft_wrap=True,
        )
    if len(ordered) > MAX_ROWS:
        console.print(f"…and {len(ordered) - MAX_ROWS} more in the report.", style="dim")


def _notes(console: Console, warnings: list[str]) -> None:
    if not warnings:
        return
    console.print()
    for warning in warnings[:MAX_NOTES]:
        console.print(f"[yellow]Note:[/] {escape(warning)}", soft_wrap=True)
    if len(warnings) > MAX_NOTES:
        console.print(f"[yellow]…and {len(warnings) - MAX_NOTES} more.[/]")


def _report_lines(console: Console, report_path: str | None) -> None:
    if report_path:
        console.print(f"\nFull report: {escape(report_path)}", soft_wrap=True)
        console.print(f"Open it:     {escape(open_command(report_path))}", soft_wrap=True)


def render_terminal(result: ScanResult, console: Console, report_path: str | None = None) -> None:
    """Print the summary. `report_path` is shown as given (relative if possible)."""
    empty = no_code_message(result)
    if empty is not None:
        console.print()
        console.print(f"[yellow]{escape(empty)}[/]", soft_wrap=True)
        _report_lines(console, report_path)
        _notes(console, result.warnings)
        console.print()
        return
    value = score(result.findings)
    letter = grade(value)
    active = result.active
    console.print()
    console.print(
        f"Post-quantum readiness: [{_GRADE_STYLE[letter]}]{value}/100 ({letter})[/] "
        f"— {meaning(value)}",
        soft_wrap=True,
    )
    if not active:
        console.print(
            f"[green]No quantum-vulnerable cryptography found[/] in {result.stats.files_checked} "
            "files. Nothing to fix."
        )
    else:
        console.print(f"[bold]{escape(findings_summary(active))}[/]")
        console.print()
        console.print("[bold]Fix these first:[/]")
        for i, fix in enumerate(top_fixes(active), start=1):
            places = "1 place" if fix.count == 1 else f"{fix.count} places"
            console.print(
                f" {i}. [{_STYLE[fix.severity]}]{escape(fix.title)}[/] ({places})", soft_wrap=True
            )
            console.print(f"    {escape(fix.fix_line)}", soft_wrap=True, style="dim")
    accepted = accepted_summary(result.findings)
    if accepted:
        console.print(f"\n{accepted} not counted in the score (see the report).")
    _report_lines(console, report_path)
    if active:
        console.print()
        _details(console, active)
    _notes(console, result.warnings)
    console.print()


def make_console(stderr: bool = False) -> Console:
    """A console that honours NO_COLOR and non-TTY output (rich does this itself)."""
    return Console(stderr=stderr, no_color=bool(os.environ.get("NO_COLOR")))
