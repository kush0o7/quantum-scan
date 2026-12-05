#!/usr/bin/env bash
# Regenerate the live sample report (published by .github/workflows/pages.yml).
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf examples/sample-output
quantum-scan examples/vulnerable-app --out examples/sample-output --plain >/dev/null
rm -f examples/sample-output/.gitignore   # the tool ignores its own output; we want this one tracked
echo "wrote examples/sample-output/report.html"
