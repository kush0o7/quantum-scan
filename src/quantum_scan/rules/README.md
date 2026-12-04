# Rules

Detection rules live here as YAML files (`*.yaml` / `*.yml`, subfolders allowed).
One rule per file. The format is documented in `src/quantum_scan/rule.py` and
`docs/adr/0003-yaml-rule-format.md`. They are packaged with the wheel and loaded by
`quantum_scan.rule_loader.load_rules()`.
