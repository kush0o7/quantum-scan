"""Terminal summary: rich panel on a real terminal, plain ASCII when piped or NO_COLOR.

Never prints code snippets (keeps secrets out of CI logs). Everything that comes from the
scanned repository (paths, titles, messages) is untrusted: it is printed through
`rich.text.Text` after control characters are made visible, never through rich markup.
"""

from __future__ import annotations

import io
import os
import re
import shlex
import sys

from rich import box
from rich.console import Console, Group, RenderableType
from rich.markup import escape as _rich_escape
from rich.padding import Padding
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from quantum_scan import __version__
from quantum_scan.models import Finding, ScanResult, Severity
from quantum_scan.scope import CHECKED, NOT_CHECKED
from quantum_scan.scoring import (
    accepted_summary,
    counts_by_severity,
    dependency_name,
    dependency_note,
    dependency_role,
    grade,
    is_trust_store,
    no_code_message,
    score,
    scored,
    top_fixes,
)

MAX_NOTES = 5
MAX_LOCATIONS = 3
BAR_WIDTH = 20
WIDTH = 80
MAX_PATH = 40
_GRADE_COLOR = {"A": "green", "B": "green", "C": "yellow", "D": "red", "F": "red"}
_SEVERITY_COLOR = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}
_FANCY = {
    "dash": "\u2014",
    "dot": "·",
    "arrow": "→",
    "bullet": "●",
    "full": "█",
    "empty": "░",
    "tick": "✓",
}
_PLAIN = {
    "dash": "-",
    "dot": "-",
    "arrow": "->",
    "bullet": "*",
    "full": "#",
    "empty": "-",
    "tick": "OK",
}

_CONTROL_CHARS = re.compile("[\\x00-\\x1f\\x7f-\\x9f\\u2028\\u2029\\u202a-\\u202e\\u2066-\\u2069]")


def clean(text: str) -> str:
    """Show control and bidi characters as visible `\\x1b`-style text.

    File names come from the repository being scanned, so they are untrusted: an ESC byte
    in a name could clear the screen or fake a hyperlink.
    """
    return _CONTROL_CHARS.sub(lambda m: f"\\x{ord(m.group()):02x}", text)


def escape(text: str) -> str:
    """`clean` plus rich-markup escaping, for the few places that still use markup."""
    return _rich_escape(clean(text))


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


def shorten(path: str, limit: int = MAX_PATH) -> str:
    """Middle-truncate a long `path:line` so the start (folder) and end (file) stay visible."""
    if len(path) <= limit:
        return path
    keep = limit - 1
    head = keep // 3
    return path[:head] + "…" + path[-(keep - head) :]


def _places(count: int) -> str:
    return "1 place" if count == 1 else f"{count} places"


def _files_with_findings(findings: list[Finding]) -> int:
    return len({f.location.path for f in findings})


def _facts_line(result: ScanResult, active: list[Finding], dot: str) -> str:
    seconds = f"{max(result.stats.duration_seconds, 0.1):.1f}s"
    checked = f"{result.stats.files_checked} files checked"
    if not active:
        return f"0 findings {dot} {checked} {dot} {seconds}"
    noun = "finding" if len(active) == 1 else "findings"
    files = _files_with_findings(active)
    in_files = f"in {files} file" + ("" if files == 1 else "s")
    return f"{len(active)} {noun} {in_files} {dot} {checked} {dot} {seconds}"


def _bar(value: int, sym: dict[str, str], color: str) -> Text:
    filled = round(value / 100 * BAR_WIDTH)
    bar = Text()
    bar.append(sym["full"] * filled, style=color)
    bar.append(sym["empty"] * (BAR_WIDTH - filled), style="dim")
    return bar


def _severity_line(active: list[Finding], sym: dict[str, str]) -> Text:
    counts = counts_by_severity(active)
    shown = [
        s
        for s in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
        if s is not Severity.CRITICAL or counts[s]
    ]
    line = Text()
    for i, severity in enumerate(shown):
        if i:
            line.append("  ")
        line.append(f"{sym['bullet']} ", style=_SEVERITY_COLOR[severity])
        line.append(f"{counts[severity]} {severity.value}")
    return line


def _header(result: ScanResult, active: list[Finding], plain: bool) -> RenderableType:
    sym = _PLAIN if plain else _FANCY
    value = score(result.findings)
    letter = grade(value)
    color = _GRADE_COLOR[letter]
    facts = Text(_facts_line(result, active, sym["dot"]), style="dim")
    top = Text()
    if not active:
        top.append(f"{value}/100  {letter} {sym['tick']}  ", style=f"bold {color}")
        top.append("No quantum-vulnerable crypto found", style=f"bold {color}")
        body: list[RenderableType] = [top, facts]
    else:
        if plain:
            top.append("Post-quantum readiness: ")
            top.append(f"{value}/100 ({letter})  ", style=f"bold {color}")
        else:
            top.append(f"{value}", style=f"bold {color}")
            top.append("/100  ", style="dim")
            top.append(f" {letter} ", style=f"bold black on {color}")
            top.append("  ")
        top.append_text(_bar(value, sym, color))
        body = [top, facts, _severity_line(active, sym)]
    if plain:
        return Group(Text(f"quantum-scan v{__version__}", style="bold"), *body)
    return Panel(
        Group(*body),
        title=f"[bold]quantum-scan[/] [dim]v{__version__}[/]",
        title_align="left",
        box=box.ROUNDED,
        width=WIDTH,
        padding=(0, 2),
    )


def _fix_groups(active: list[Finding], sym: dict[str, str]) -> list[RenderableType]:
    by_rule: dict[str, list[Finding]] = {}
    for finding in sorted(active, key=lambda f: (f.location.path, f.location.line)):
        by_rule.setdefault(finding.rule_id, []).append(finding)
    out: list[RenderableType] = []
    for number, fix in enumerate(top_fixes(active), start=1):
        head = Table.grid(expand=True)
        head.add_column(no_wrap=True)
        head.add_column(ratio=1)
        head.add_column(justify="right", no_wrap=True)
        label = Text(f"{fix.severity.value.upper()} {sym['dot']} {_places(fix.count)}")
        label.stylize(_SEVERITY_COLOR[fix.severity])
        head.add_row(Text(f"{number}  ", style="bold"), Text(clean(fix.title), style="bold"), label)
        step = Table.grid(padding=(0, 1))
        step.add_column(no_wrap=True)
        step.add_column(ratio=1)
        step.add_row(Text(sym["arrow"], style="cyan"), Text(clean(fix.fix_line)))
        places = [
            shorten(f"{clean(f.location.path)}:{f.location.line}") for f in by_rule[fix.rule_id]
        ]
        shown = places[:MAX_LOCATIONS]
        if len(places) > MAX_LOCATIONS:
            shown.append(f"+{len(places) - MAX_LOCATIONS} more")
        where = Text(f" {sym['dot']} ".join(shown), style="dim")
        out.append(Group(head, Padding(step, (0, 0, 0, 3)), Padding(where, (0, 0, 0, 3))))
    return out


MAX_ROWS = 3
MAX_DIRECT_DEPS = 5
_GROUP_TITLES = {"config": "Config", "certificate": "Certificates"}


def _section(title: str, rows: list[tuple[str, str]], sym: dict[str, str]) -> RenderableType:
    """A small titled list: 'Config (3)' then up to MAX_ROWS 'what  where' lines."""
    head = Text.assemble((title, "bold"), (f" ({len(rows)})", "dim"))
    lines: list[RenderableType] = [head]
    for what, where in rows[:MAX_ROWS]:
        lines.append(Padding(Text.assemble(what, (f"  {sym['dot']} {where}", "dim")), (0, 0, 0, 2)))
    if len(rows) > MAX_ROWS:
        lines.append(Padding(Text(f"+{len(rows) - MAX_ROWS} more", style="dim"), (0, 0, 0, 2)))
    return Group(*lines)


def _kind_sections(
    active: list[Finding], sym: dict[str, str], shown: set[str]
) -> list[RenderableType]:
    """Config / Certificates lists; rules already listed under 'Fix these first' are skipped."""
    out: list[RenderableType] = []
    for kind, title in _GROUP_TITLES.items():
        items = sorted(
            (f for f in active if f.kind == kind and f.rule_id not in shown),
            key=lambda f: (-f.severity.rank, f.location.path),
        )
        rows = [
            (
                clean(first_sentence(f.title, 46)),
                shorten(f"{clean(f.location.path)}:{f.location.line}", 30),
            )
            for f in items
        ]
        if rows:
            out.append(_section(title, rows, sym))
    return out


def _dependency_section(inventory: list[Finding], sym: dict[str, str]) -> RenderableType | None:
    """Direct libraries one per line; transitive ones collapse into a single line."""
    if not inventory:
        return None
    direct = [f for f in inventory if dependency_role(f) != "transitive"]
    transitive = len(inventory) - len(direct)
    direct.sort(key=lambda f: (not dependency_note(f).startswith("used"), dependency_name(f)))
    lines: list[RenderableType] = [
        Text.assemble(("Dependencies", "bold"), (" (inventory, not scored)", "dim"))
    ]
    for f in direct[:MAX_DIRECT_DEPS]:
        name = clean(dependency_name(f))
        note = shorten(clean(dependency_note(f)), 56)
        lines.append(Padding(Text.assemble(name, (f"  {sym['dot']} {note}", "dim")), (0, 0, 0, 2)))
    if len(direct) > MAX_DIRECT_DEPS:
        extra = len(direct) - MAX_DIRECT_DEPS
        lines.append(Padding(Text(f"+{extra} more direct", style="dim"), (0, 0, 0, 2)))
    if transitive:
        noun = "library" if transitive == 1 else "libraries"
        lines.append(
            Padding(
                Text(
                    f"+ {transitive} transitive crypto {noun} {sym['dash']} see report",
                    style="dim",
                ),
                (0, 0, 0, 2),
            )
        )
    return Group(*lines)


def _notes(console: Console, warnings: list[str]) -> None:
    if not warnings:
        return
    console.print()
    for warning in warnings[:MAX_NOTES]:
        console.print(Text.assemble(("Note: ", "yellow"), clean(warning)), soft_wrap=True)
    if len(warnings) > MAX_NOTES:
        console.print(Text(f"...and {len(warnings) - MAX_NOTES} more.", style="yellow"))


def _footer(
    console: Console, report_path: str | None, plain: bool, next_command: str | None
) -> None:
    if not report_path:
        return
    next_command = next_command or open_command(report_path)
    console.print()
    if plain:
        console.print(Text(f"Full report: {clean(report_path)}"), soft_wrap=True)
        console.print(Text(f"Next: {clean(next_command)}"), soft_wrap=True)
    else:
        console.print(
            Text.assemble("📄 ", ("Full report  ", "bold"), clean(report_path)), soft_wrap=True
        )
        console.print(
            Text.assemble("💡 ", ("Next         ", "bold"), clean(next_command)), soft_wrap=True
        )


def render_terminal(
    result: ScanResult,
    console: Console,
    report_path: str | None = None,
    *,
    plain: bool = False,
) -> None:
    """Print the summary (<= 30 lines). `report_path` is shown as given."""
    plain = plain or not console.is_terminal or console.no_color
    if plain:
        # Plain output has no styling, so render it off-screen and drop trailing spaces.
        inner = Console(width=min(console.width, WIDTH), file=io.StringIO(), force_terminal=False)
        _render(result, inner, report_path, plain=True)
        text = inner.file.getvalue()  # type: ignore[attr-defined]
        for line in text.split("\n")[:-1]:
            console.print(Text(line.rstrip()), soft_wrap=True, highlight=False)
        return
    _render(result, console, report_path, plain=False)


def _render(result: ScanResult, console: Console, report_path: str | None, *, plain: bool) -> None:
    sym = _PLAIN if plain else _FANCY
    width = min(console.width, WIDTH)
    console.print()
    empty = no_code_message(result)
    if empty is not None:
        console.print(Text(clean(empty), style="yellow"), soft_wrap=True)
        _footer(console, report_path, plain, None)
        _notes(console, result.warnings)
        console.print()
        return
    active = scored(result.active)
    inventory = [f for f in result.active if f.kind == "dependency"]
    trust_stores = [f for f in result.active if is_trust_store(f)]
    console.print(_header(result, active, plain))
    next_command = None
    if active:
        console.print()
        console.print(Text("Fix these first", style="bold"))
        fixes = top_fixes(active)
        for i, group in enumerate(_fix_groups(active, sym)):
            if i:
                console.print()
            console.print(group, width=width)
        next_command = f"quantum-scan explain {fixes[0].rule_id}"
        remaining = len({f.rule_id for f in active}) - len(fixes)
        if remaining > 0:
            noun = "group" if remaining == 1 else "groups"
            console.print(Text(f"+{remaining} more {noun} in the report", style="dim"))
    for section in _kind_sections(active, sym, {fix.rule_id for fix in top_fixes(active)}):
        console.print()
        console.print(section, width=width)
    if trust_stores:
        noun = "file" if len(trust_stores) == 1 else "files"
        console.print()
        console.print(
            Text(
                f"{len(trust_stores)} trust-store {noun} (public CA certs) {sym['dash']} "
                "not scored, see report",
                style="dim",
            ),
            width=width,
        )
    deps = _dependency_section(inventory, sym)
    if deps is not None:
        console.print()
        console.print(deps, width=width)
    accepted = accepted_summary(result.findings)
    if accepted:
        console.print(Text(f"{accepted} not counted in the score (see the report).", style="dim"))
    console.print()
    console.print(Text(f"Checked: {CHECKED}", style="dim"))
    console.print(Text(f"Not checked: {NOT_CHECKED}", style="dim"))
    _footer(console, report_path, plain, next_command)
    _notes(console, result.warnings)
    console.print()


def make_console(stderr: bool = False) -> Console:
    """A console that honours NO_COLOR and non-TTY output (rich does this itself)."""
    return Console(stderr=stderr, no_color=bool(os.environ.get("NO_COLOR")))
