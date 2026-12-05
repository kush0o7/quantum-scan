"""Command line interface. `quantum-scan` with no arguments scans the current folder."""

from __future__ import annotations

import contextlib
import difflib
import os
import tempfile
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.markup import escape
from rich.progress import BarColumn, Progress, ProgressColumn, SpinnerColumn, Task, TextColumn
from rich.text import Text
from typer.core import TyperGroup

from quantum_scan import __version__
from quantum_scan.accepted import BaselineError, write_baseline
from quantum_scan.models import ScanResult, Severity
from quantum_scan.reporters.html import render_html
from quantum_scan.reporters.terminal import make_console, render_terminal
from quantum_scan.rule_loader import RuleError, load_rules
from quantum_scan.scan import run_scan
from quantum_scan.walker import ScanPathError

DEFAULT_OUT = "quantum-scan-report"
BIG_REPO_FILES = 500
EXIT_OK, EXIT_FINDINGS, EXIT_ERROR, EXIT_CANCELLED = 0, 1, 2, 130
_FORMATS = ("html", "md", "cbom", "sarif")
_COMMANDS = {"scan", "explain", "init", "fix", "mcp"}

_EPILOG = """\b
Examples:
  quantum-scan                          scan this folder, write the report
  quantum-scan scan src --fail-on high  fail CI on new high-risk findings
  quantum-scan explain py.cryptography.rsa-keygen

More options: quantum-scan scan --help
"""


_FAIL_ON = ("critical", "high", "medium", "low")


class _DefaultScanGroup(TyperGroup):
    """Treat `quantum-scan [args]` as `quantum-scan scan [args]` unless a command is named."""

    def parse_args(self, ctx: Any, args: list[str]) -> list[str]:
        if not args:
            args = ["scan"]
        elif args[0] not in _COMMANDS and args[0] not in ("--help", "-h", "--version"):
            args = ["scan", *args]
        return super().parse_args(ctx, args)


app = typer.Typer(
    cls=_DefaultScanGroup,
    help="Find quantum-vulnerable encryption (RSA, ECC, DH) in your code. Free, offline, no setup.",
    epilog=_EPILOG,
    rich_markup_mode=None,
    add_completion=False,
    context_settings={"help_option_names": ["-h", "--help"]},
    no_args_is_help=False,
)


def _version(value: bool) -> None:
    if value:
        typer.echo(f"quantum-scan {__version__}")
        raise typer.Exit()


@app.callback()
def _root(
    version: bool = typer.Option(
        False, "--version", callback=_version, is_eager=True, help="Show the version and exit."
    ),
) -> None:
    pass


def _fail(message: str, todo: str) -> typer.Exit:
    """Print a one-line error plus what to do; return the Exit to raise."""
    err = Console(stderr=True, no_color=bool(os.environ.get("NO_COLOR")))
    err.print(f"[bold red]Error:[/] {escape(message)}", soft_wrap=True)
    err.print(f"[bold]What to do:[/] {escape(todo)}", soft_wrap=True)
    return typer.Exit(EXIT_ERROR)


def _split_error(exc: Exception, default_todo: str) -> typer.Exit:
    """Errors carry 'problem. fix' text: show the first sentence, then the rest as the fix."""
    text = " ".join(str(exc).split()) if "\n" not in str(exc) else str(exc)
    head, sep, tail = text.partition(". ")
    if sep and "\n" not in text:
        return _fail(head + ".", tail)
    return _fail(text, default_todo)


def _parse_formats(raw: str) -> list[str]:
    wanted: list[str] = []
    for part in raw.lower().replace(" ", "").split(","):
        if part == "all":
            wanted.extend(_FORMATS)
        elif part in _FORMATS:
            wanted.append(part)
        elif part:
            raise _fail(f"Unknown format '{part}'.", "Use html, md, cbom, sarif, or all.")
    return list(dict.fromkeys(wanted)) or ["html"]


def _parse_fail_on(value: str | None) -> int | None:
    if value is None:
        return None
    if value.lower() not in _FAIL_ON:
        raise _fail(f"Unknown --fail-on value '{value}'.", f"Use one of: {', '.join(_FAIL_ON)}.")
    return Severity(value.lower()).rank


def _prepare_out_dir(out: Path) -> None:
    if out.is_symlink() or (out.exists() and not out.is_dir()):
        raise _fail(
            f"Cannot write reports to {out}: it is a file or a symlink.",
            "Pass a folder with --out, for example `--out reports`.",
        )
    try:
        out.mkdir(parents=True, exist_ok=True)
        gitignore = out / ".gitignore"
        if not gitignore.exists():
            gitignore.write_text("*\n", encoding="utf-8")
    except OSError as exc:
        raise _write_failed(out, exc) from exc


def _write_failed(out: Path, exc: OSError) -> typer.Exit:
    return _fail(
        f"Cannot write the report to {out} ({exc.strerror or exc}).",
        "Check that the folder is writable, or pick another with --out.",
    )


def _write_report(out: Path, html: str) -> Path:
    target = out / "report.html"
    try:
        fd, tmp = tempfile.mkstemp(dir=out, prefix=".report-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(html)
            os.chmod(tmp, 0o644)
            os.replace(tmp, target)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
    except OSError as exc:
        raise _write_failed(out, exc) from exc
    return target


class _MaybeBar(BarColumn):
    """Show the bar only for big repos; small ones get a spinner."""

    def render(self, task: Task) -> Any:
        return super().render(task) if task.fields.get("big") else Text("")


class _Count(ProgressColumn):
    def render(self, task: Task) -> Text:
        if task.fields.get("big"):
            return Text(f"{task.completed:.0f}/{task.total:.0f} files")
        return Text("")


def _scan_with_progress(path: Path, baseline: Path | None) -> ScanResult:
    err = Console(stderr=True, no_color=bool(os.environ.get("NO_COLOR")))
    progress = Progress(
        SpinnerColumn(),
        TextColumn("Scanning {task.fields[where]}"),
        _MaybeBar(),
        _Count(),
        console=err,
        transient=True,
    )
    with progress:
        task = progress.add_task("scan", total=None, where=escape(str(path)), big=False)

        def on_progress(done: int, total: int) -> None:
            progress.update(task, completed=done, total=total, big=total > BIG_REPO_FILES)

        return run_scan(path, baseline=baseline, progress=on_progress)


def _display_path(path: Path) -> str:
    try:
        return os.path.relpath(path)
    except ValueError:  # different drive on Windows
        return str(path)


@app.command(help="Scan a folder (default: the current one) and write a report.")
def scan(
    path: Path = typer.Argument(Path(), help="Folder or file to scan."),
    format: str = typer.Option(
        "html", "--format", "-f", help="html (default), md, cbom, sarif, or all. Comma-separate."
    ),
    out: Path = typer.Option(
        Path(DEFAULT_OUT), "--out", "-o", help="Folder for the reports (made if missing)."
    ),
    fail_on: str | None = typer.Option(
        None,
        "--fail-on",
        metavar="SEVERITY",
        help="Exit 1 if an active finding is at least this severe: critical, high, medium, low.",
    ),
    baseline: Path | None = typer.Option(
        None, "--baseline", help="Ignore findings already listed in this baseline file."
    ),
    write_baseline_to: Path | None = typer.Option(
        None, "--write-baseline", help="Save today's findings as a baseline file."
    ),
    plain: bool = typer.Option(
        False, "--plain", help="Plain ASCII output (also used when piped or NO_COLOR is set)."
    ),
) -> None:
    formats = _parse_formats(format)
    limit = _parse_fail_on(fail_on)
    _prepare_out_dir(out)
    console = make_console()
    try:
        result = _scan_with_progress(path, baseline)
        if write_baseline_to is not None:
            write_baseline(write_baseline_to, result.findings)
        report = _write_report(out, render_html(result))
    except KeyboardInterrupt:
        Console(stderr=True).print("Scan cancelled.")
        raise typer.Exit(EXIT_CANCELLED) from None
    except ScanPathError as exc:
        raise _split_error(exc, "Check the path and try again.") from exc
    except RuleError as exc:
        raise _split_error(
            exc, "Fix the rule file named above, or reinstall quantum-scan."
        ) from exc
    except BaselineError as exc:
        raise _split_error(exc, "Check the baseline file path.") from exc
    except OSError as exc:
        raise _write_failed(out, exc) from exc

    render_terminal(result, console, _display_path(report), plain=plain)
    if write_baseline_to is not None:
        console.print(f"Baseline saved to {escape(str(write_baseline_to))}.", soft_wrap=True)
    if any(f != "html" for f in formats):
        Console(stderr=True).print("md/cbom/sarif output arrives in the next update.")
    if limit is not None and any(f.severity.rank >= limit for f in result.active):
        raise typer.Exit(EXIT_FINDINGS)


@app.command(help="Explain a rule in plain English: what it finds, why, and how to fix it.")
def explain(
    rule_id: str = typer.Argument(..., help="For example py.cryptography.rsa-keygen"),
) -> None:
    console = make_console()
    try:
        rules = {rule.id: rule for rule in load_rules()}
    except RuleError as exc:
        raise _split_error(exc, "Reinstall quantum-scan.") from exc
    rule = rules.get(rule_id)
    if rule is None:
        close = difflib.get_close_matches(rule_id, list(rules), n=3, cutoff=0.5)
        hint = f" Did you mean: {', '.join(close)}?" if close else ""
        raise _fail(
            f"No rule called '{rule_id}'.{hint}",
            "Rule ids look like py.cryptography.rsa-keygen. Known ids: " + ", ".join(sorted(rules)),
        )
    console.print(f"[bold]{escape(rule.title)}[/] ({escape(rule.id)}, {rule.severity.value})")
    console.print(f"\n{escape(' '.join(rule.message.split()))}")
    console.print(f"\n[bold]Why it matters[/]\n{escape(' '.join(rule.why.split()))}")
    console.print(f"\n[bold]How to fix it[/]\n{escape(rule.fix.rstrip())}", highlight=False)
    if rule.references:
        console.print("\n[bold]Read more[/]")
        for ref in rule.references:
            console.print(f"  {escape(ref)}", soft_wrap=True)


@app.command(help="Run as an MCP server over stdio, for Claude Code, Cursor and other AI tools.")
def mcp() -> None:
    try:
        from quantum_scan.mcp_server import serve
    except ModuleNotFoundError as exc:
        if exc.name is None or not exc.name.startswith("mcp"):
            raise
        raise _fail(
            "The MCP server needs an optional package that is not installed.",
            'Run: pip install "quantum-scan[mcp]"  (or: pipx install "quantum-scan[mcp]")',
        ) from exc
    serve()


@app.command(help="Set up a GitHub Action for this repo (coming soon).")
def init() -> None:
    typer.echo("`quantum-scan init` (GitHub Action setup) arrives soon. Nothing was changed.")


@app.command(help="Show a post-quantum fix as a diff (coming soon).")
def fix(
    dry_run: bool = typer.Option(False, "--dry-run", help="Show changes without writing them."),
) -> None:
    del dry_run
    typer.echo("`quantum-scan fix --dry-run` arrives soon. Nothing was changed.")


def main() -> None:
    app()
