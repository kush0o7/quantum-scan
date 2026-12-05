"""Dependency scanner: parsers, direct vs transitive, one finding per package, linking."""

from __future__ import annotations

import json
from pathlib import Path

from quantum_scan.models import Finding, Severity
from quantum_scan.scan import run_scan
from quantum_scan.scoring import score

RULE_PY = "dep.pypi.classical-crypto-library"
RULE_NPM = "dep.npm.classical-crypto-library"


def deps(root: Path) -> dict[str, Finding]:
    return {f.library: f for f in run_scan(root).findings if f.kind == "dependency"}


def put(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_requirements_extras_and_markers(tmp_path: Path) -> None:
    put(
        tmp_path,
        "requirements-dev.txt",
        "# c\nCryptography==42.0.1 ; python_version>'3.8'\n"
        "PyJWT[crypto]>=2.8\n-r base.txt\nrequests\n",
    )
    found = deps(tmp_path)
    assert set(found) == {"cryptography", "pyjwt"}
    assert "direct dependency" in found["cryptography"].snippet
    assert "42.0.1" in found["cryptography"].snippet
    assert found["cryptography"].location.line == 2
    assert found["cryptography"].severity is Severity.INFO


def test_plain_pyjwt_is_not_flagged(tmp_path: Path) -> None:
    put(tmp_path, "requirements.txt", "PyJWT>=2.8\n")
    assert deps(tmp_path) == {}


def test_transitive_when_manifest_exists(tmp_path: Path) -> None:
    put(tmp_path, "package.json", json.dumps({"dependencies": {"express": "^4"}}))
    put(
        tmp_path,
        "package-lock.json",
        json.dumps(
            {
                "packages": {
                    "": {},
                    "node_modules/express": {"version": "4.19.0"},
                    "node_modules/express/node_modules/node-forge": {"version": "1.3.1"},
                }
            }
        ),
    )
    (finding,) = deps(tmp_path).values()
    assert finding.rule_id == RULE_NPM
    assert (
        "transitive dependency" in finding.snippet and finding.location.path == "package-lock.json"
    )


def test_direct_wins_and_one_finding_per_package(tmp_path: Path) -> None:
    put(tmp_path, "package.json", json.dumps({"dependencies": {"node-forge": "^1"}}))
    put(
        tmp_path,
        "package-lock.json",
        json.dumps({"packages": {"node_modules/node-forge": {"version": "1.3.1"}}}),
    )
    put(tmp_path, "yarn.lock", '"node-forge@^1":\n  version "1.3.1"\n')
    result = [f for f in run_scan(tmp_path).findings if f.kind == "dependency"]
    assert len(result) == 1
    only = result[0]
    assert only.location.path == "package.json"
    assert "direct dependency" in only.snippet and "also locked in" in only.snippet


def test_uv_lock_marks_root_dependencies_direct(tmp_path: Path) -> None:
    put(
        tmp_path,
        "uv.lock",
        'version = 1\n[[package]]\nname = "app"\nsource = { virtual = "." }\n'
        'dependencies = [{ name = "paramiko" }]\n'
        '[[package]]\nname = "paramiko"\nversion = "3.4.0"\n'
        '[[package]]\nname = "rsa"\nversion = "4.9"\n',
    )
    found = deps(tmp_path)
    assert "direct dependency" in found["paramiko"].snippet
    assert "transitive" in found["rsa"].snippet


def test_pyproject_poetry_and_lock_formats(tmp_path: Path) -> None:
    put(
        tmp_path,
        "a/pyproject.toml",
        '[tool.poetry.dependencies]\npython = "^3.11"\necdsa = "^0.19"\n',
    )
    put(
        tmp_path,
        "b/Pipfile.lock",
        json.dumps({"default": {"rsa": {"version": "==4.9"}}, "develop": {}}),
    )
    put(tmp_path, "c/pnpm-lock.yaml", "packages:\n  /elliptic@6.5.5:\n    resolution: {}\n")
    found = {f.location.path for f in run_scan(tmp_path).findings if f.kind == "dependency"}
    assert found == {"a/pyproject.toml", "b/Pipfile.lock", "c/pnpm-lock.yaml"}


def test_links_to_code_use(tmp_path: Path) -> None:
    put(tmp_path, "requirements.txt", "cryptography==42.0.1\n")
    put(
        tmp_path,
        "keys.py",
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "rsa.generate_private_key(65537, 2048)\n",
    )
    result = run_scan(tmp_path)
    dep = next(f for f in result.findings if f.kind == "dependency")
    assert "used in code: keys.py:2" in dep.snippet


def test_inventory_does_not_change_the_score(tmp_path: Path) -> None:
    put(tmp_path, "requirements.txt", "cryptography==42.0.1\nrsa==4.9\n")
    put(tmp_path, "ok.py", "x = 1\n")
    result = run_scan(tmp_path)
    assert len([f for f in result.findings if f.kind == "dependency"]) == 2
    assert score(result.findings) == 100


def test_malformed_files_never_crash(tmp_path: Path) -> None:
    put(tmp_path, "package.json", "{not json")
    put(tmp_path, "pyproject.toml", "= = =")
    put(tmp_path, "pnpm-lock.yaml", ": : :\n  - [")
    put(tmp_path, "poetry.lock", "\x00garbage")
    assert deps(tmp_path) == {}


def test_node_modules_manifests_are_ignored(tmp_path: Path) -> None:
    put(tmp_path, "node_modules/x/package.json", json.dumps({"dependencies": {"node-forge": "1"}}))
    assert deps(tmp_path) == {}


def test_large_lockfile_is_read(tmp_path: Path) -> None:
    entries = {f"node_modules/p{i}": {"version": "1.0.0"} for i in range(60000)}
    entries["node_modules/elliptic"] = {"version": "6.5.5"}
    put(tmp_path, "package-lock.json", json.dumps({"packages": entries}))
    assert (tmp_path / "package-lock.json").stat().st_size > 2_000_000
    assert "elliptic" in deps(tmp_path)
