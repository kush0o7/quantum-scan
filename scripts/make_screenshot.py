"""Regenerate docs/assets/terminal.svg from a REAL scan of examples/vulnerable-app.

Run from the repo root:  .venv/bin/python scripts/make_screenshot.py
"""

from __future__ import annotations

import io
from pathlib import Path

from rich.console import Console

from quantum_scan.reporters.terminal import render_terminal
from quantum_scan.scan import run_scan

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "examples" / "vulnerable-app"
OUT = ROOT / "docs" / "assets" / "terminal.svg"


def main() -> None:
    result = run_scan(APP)
    console = Console(
        record=True, width=80, force_terminal=True, color_system="truecolor", file=io.StringIO()
    )
    render_terminal(result, console, "quantum-scan-report/report.html")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    console.save_svg(str(OUT), title="quantum-scan")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
