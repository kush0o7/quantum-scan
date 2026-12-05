"""Render docs/assets/social-preview.png (1280x640) with headless Chrome.

.venv/bin/python scripts/make_social_preview.py [a|b|c]     # which logo to use
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "docs" / "assets"
CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"

PAGE = """<!doctype html><meta charset=utf-8>
<style>
html,body{{margin:0;width:1280px;height:640px;background:#0d1117;color:#e6edf3;
  font-family:-apple-system,"Segoe UI",Helvetica,Arial,sans-serif;overflow:hidden}}
.wrap{{display:flex;height:640px;align-items:center;padding:0 64px;gap:48px}}
.left{{flex:0 0 470px}}
.logo{{width:96px;height:96px}}
h1{{font-size:64px;margin:20px 0 12px;letter-spacing:-1px}}
p{{font-size:30px;line-height:1.3;color:#9fb0c3;margin:0}}
.pill{{display:inline-block;margin-top:28px;font-size:22px;color:#7df9c8;
  border:2px solid #2b5a4b;border-radius:999px;padding:6px 18px}}
.shot{{flex:1;border-radius:14px;overflow:hidden;box-shadow:0 20px 60px #000a}}
.shot img{{width:100%;display:block}}
</style>
<div class=wrap>
 <div class=left>
  <img class=logo src="file://{logo}">
  <h1>quantum-scan</h1>
  <p>Find the crypto quantum computers will break. Get a plan to fix it.</p>
  <span class=pill>Free &middot; local &middot; one command</span>
 </div>
 <div class=shot><img src="file://{shot}"></div>
</div>"""


def main() -> None:
    choice = sys.argv[1] if len(sys.argv) > 1 else "a"
    html = PAGE.format(logo=ASSETS / f"logo-{choice}.svg", shot=ASSETS / "terminal.svg")
    with tempfile.TemporaryDirectory() as tmp:
        page = Path(tmp) / "social.html"
        page.write_text(html, encoding="utf-8")
        out = ASSETS / "social-preview.png"
        subprocess.run(  # noqa: S603 - fixed Chrome path and our own page
            [
                CHROME,
                "--headless=new",
                "--disable-gpu",
                "--hide-scrollbars",
                "--window-size=1280,640",
                f"--screenshot={out}",
                f"file://{page}",
            ],
            check=True,
            capture_output=True,
        )
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
