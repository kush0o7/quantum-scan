"""The real-world harness: safe defaults and spreadsheet-safe output (no network used)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / "scripts" / "realworld.py"
spec = importlib.util.spec_from_file_location("realworld", SCRIPT)
assert spec and spec.loader
rw = importlib.util.module_from_spec(spec)
sys.modules["realworld"] = rw
spec.loader.exec_module(rw)


def test_cache_inside_the_repo_is_refused() -> None:
    with pytest.raises(SystemExit):
        rw.outside_repo(SCRIPT.parents[1] / "cache", "cache")
    assert rw.outside_repo(Path.home() / "somewhere-else", "cache").name == "somewhere-else"


def test_repo_list_validates_names(tmp_path: Path) -> None:
    good = tmp_path / "ok.csv"
    good.write_text("repo,category\nowner/name,bank\n# skipped\nowner/name,bank\n")
    assert rw.read_repos(good) == ["owner/name"]
    bad = tmp_path / "bad.csv"
    bad.write_text("repo\n../../etc/passwd\n")
    with pytest.raises(SystemExit):
        rw.read_repos(bad)


def test_csv_cells_cannot_be_formulas() -> None:
    assert rw.csv_safe("=1+1") == "'=1+1" and rw.csv_safe("plain") == "plain"


@pytest.mark.parametrize(
    ("algorithm", "text", "expected"),
    [("RSA", "", "RSA"), ("ECDH", "", "ECC"), ("EdDSA", "", "Ed25519"),
     ("unknown", "KexAlgorithms diffie-hellman-group14", "DH"), ("unknown", "nothing", "unknown")],
)  # fmt: skip
def test_algorithm_family(algorithm: str, text: str, expected: str) -> None:
    assert rw.family(algorithm, text) == expected


def test_sample_leaves_out_private_keys(tmp_path: Path) -> None:
    def find(kind: str) -> dict[str, object]:
        return {"kind": kind, "rule_id": "r", "severity": "low", "path": "a.py", "line": 1,
                "snippet": "x"}  # fmt: skip

    record = {"repo": "o/n", "url": "https://github.com/o/n", "commit": "abc", "error": None,
              "findings": [find("code"), find("private_key")]}  # fmt: skip
    out = tmp_path / "s.csv"
    assert rw.write_sample([record], out, 50, 1) == 1
    text = out.read_text()
    assert "private_key" not in text and ",tp_fp" in text.splitlines()[0]
