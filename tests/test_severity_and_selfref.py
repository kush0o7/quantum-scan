"""Test/example code ranks one level lower; a lockfile is never 'also locked in' itself."""

from __future__ import annotations

from pathlib import Path

from quantum_scan.scan import run_scan

RSA = (
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
)


def _severity(root: Path, relpath: str) -> str:
    target = root / relpath
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(RSA)
    (finding,) = [f for f in run_scan(root).findings if f.location.path == relpath]
    return finding.severity.value


def test_test_and_example_code_is_one_level_lower(tmp_path: Path) -> None:
    assert _severity(tmp_path, "app/keys.py") == "high"
    assert _severity(tmp_path, "tests/test_keys.py") == "medium"
    assert _severity(tmp_path, "examples/demo.py") == "medium"


def test_downgraded_findings_stay_listed(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_k.py").write_text(RSA)
    result = run_scan(tmp_path)
    assert len(result.active) == 1


def test_lockfile_only_dependency_does_not_reference_itself(tmp_path: Path) -> None:
    lock = '[[package]]\nname = "cryptography"\nversion = "42.0.0"\n'
    (tmp_path / "poetry.lock").write_text(lock)
    (finding,) = [f for f in run_scan(tmp_path).findings if f.kind == "dependency"]
    assert "also locked in" not in finding.snippet


def test_two_versions_in_one_lockfile_do_not_reference_it(tmp_path: Path) -> None:
    (tmp_path / "package-lock.json").write_text(
        '{"lockfileVersion":3,"packages":{"":{},'
        '"node_modules/jose":{"version":"5.10.0"},'
        '"node_modules/a/node_modules/jose":{"version":"6.2.4"}}}'
    )
    (finding,) = [f for f in run_scan(tmp_path).findings if f.kind == "dependency"]
    assert "5.10.0" in finding.snippet and "also locked in" not in finding.snippet


def test_other_lockfiles_are_still_mentioned(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("cryptography==42.0.0\n")
    (tmp_path / "poetry.lock").write_text(
        '[[package]]\nname = "cryptography"\nversion = "42.0.0"\n'
    )
    (finding,) = [f for f in run_scan(tmp_path).findings if f.kind == "dependency"]
    assert "also locked in poetry.lock" in finding.snippet
