from __future__ import annotations

import os
import time
import warnings
from pathlib import Path

import pytest

from quantum_scan.walker import (
    IgnoreFileError,
    ScanPathError,
    classify_path,
    load_ignore_spec,
    read_bounded,
    read_source,
    walk,
)


def make(root: Path, relpath: str, content: bytes | str = "x = 1\n") -> Path:
    path = root / relpath
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, str):
        path.write_bytes(content.encode())
    else:
        path.write_bytes(content)
    return path


def symlink_or_skip(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=target.is_dir())
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available")


def relpaths(root: Path) -> list[str]:
    return [f.relpath for f in walk(root).files]


def test_basic_walk_sorted_and_posix(tmp_path: Path) -> None:
    make(tmp_path, "b.py")
    make(tmp_path, "a/z.js")
    make(tmp_path, "a/b/c.txt")
    result = walk(tmp_path)
    assert [f.relpath for f in result.files] == ["a/b/c.txt", "a/z.js", "b.py"]
    assert all(f.path.is_absolute() for f in result.files)
    assert result.files[0].size == len("x = 1\n")
    assert result.skipped == {}


def test_deterministic_order(tmp_path: Path) -> None:
    for name in ["m.py", "a.py", "z.py", "d/x.py", "d/a.py"]:
        make(tmp_path, name)
    assert relpaths(tmp_path) == relpaths(tmp_path) == sorted(relpaths(tmp_path))


@pytest.mark.parametrize(
    "name",
    [
        ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", "dist",
        "build", "vendor", "third_party", ".tox", ".nox", ".mypy_cache", ".pytest_cache",
        ".ruff_cache", "site-packages", "bower_components", ".next", ".nuxt", "coverage",
        "target", "quantum-scan-report",
    ],
)  # fmt: skip
def test_ignored_dirs_pruned(tmp_path: Path, name: str) -> None:
    make(tmp_path, "keep.py")
    make(tmp_path, f"{name}/inner.py")
    make(tmp_path, f"pkg/{name}/deep/inner.py")
    result = walk(tmp_path)
    assert [f.relpath for f in result.files] == ["keep.py"]
    assert result.skipped == {"ignored-dir": 2}


def test_env_dir_is_scanned_and_case_insensitive_ignore(tmp_path: Path) -> None:
    make(tmp_path, "env/real.py")
    make(tmp_path, "Node_Modules/x.js")
    make(tmp_path, "BUILD/y.py")
    result = walk(tmp_path)
    assert [f.relpath for f in result.files] == ["env/real.py"]
    assert result.skipped == {"ignored-dir": 2}


def test_root_named_like_ignored_dir_is_scanned(tmp_path: Path) -> None:
    root = tmp_path / "build"
    make(root, "a.py")
    assert relpaths(root) == ["a.py"]


def test_binary_by_extension_and_nul_sniff(tmp_path: Path) -> None:
    make(tmp_path, "logo.png", b"\x89PNG not even read")
    make(tmp_path, "blob.dat", b"abc\x00def")
    make(tmp_path, "late_nul.txt", b"a" * 9000 + b"\x00")
    make(tmp_path, "ok.txt", "hello")
    result = walk(tmp_path)
    assert sorted(f.relpath for f in result.files) == ["late_nul.txt", "ok.txt"]
    assert result.skipped == {"binary": 2}  # NUL after 8 KiB is not sniffed


def test_too_large(tmp_path: Path) -> None:
    make(tmp_path, "big.py", "a" * 101)
    make(tmp_path, "edge.py", "a" * 100)
    result = walk(tmp_path, max_file_size=100)
    assert [f.relpath for f in result.files] == ["edge.py"]
    assert result.skipped == {"too-large": 1}


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs POSIX non-root")
def test_unreadable_not_fatal(tmp_path: Path) -> None:
    make(tmp_path, "ok.py")
    secret = make(tmp_path, "locked.py")
    secret.chmod(0)
    locked_dir = tmp_path / "locked"
    make(locked_dir, "x.py")
    locked_dir.chmod(0)
    try:
        result = walk(tmp_path)
    finally:
        secret.chmod(0o644)
        locked_dir.chmod(0o755)
    assert [f.relpath for f in result.files] == ["ok.py"]
    assert result.skipped == {"unreadable": 2}


def test_symlink_dir_not_followed(tmp_path: Path) -> None:
    root = tmp_path / "root"
    make(root, "real/a.py")
    symlink_or_skip(root / "link", root / "real")
    result = walk(root)
    assert [f.relpath for f in result.files] == ["real/a.py"]
    assert result.skipped == {"symlink": 1}


def test_symlink_file_escaping_root_skipped(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    outside = make(tmp_path, "outside.py")
    make(root, "inside.py")
    symlink_or_skip(root / "escape.py", outside)
    symlink_or_skip(root / "alias.py", root / "inside.py")
    result = walk(root)
    assert [f.relpath for f in result.files] == ["inside.py"]
    assert result.skipped == {"symlink": 2}
    assert all(root.resolve() in f.path.parents for f in result.files)


def test_broken_symlink_not_fatal(tmp_path: Path) -> None:
    make(tmp_path, "ok.py")
    symlink_or_skip(tmp_path / "dead.py", tmp_path / "missing.py")
    result = walk(tmp_path)
    assert [f.relpath for f in result.files] == ["ok.py"]
    assert result.skipped == {"symlink": 1}


def test_single_file_root(tmp_path: Path) -> None:
    target = make(tmp_path, "sub/tool.py")
    result = walk(target)
    assert [f.relpath for f in result.files] == ["tool.py"]
    assert result.files[0].language == "python"


def test_single_file_root_binary(tmp_path: Path) -> None:
    target = make(tmp_path, "x.bin", b"\x00\x01")
    result = walk(target)
    assert result.files == []
    assert result.skipped == {"binary": 1}


def test_nonexistent_root(tmp_path: Path) -> None:
    with pytest.raises(ScanPathError) as info:
        walk(tmp_path / "nope")
    assert "Check the path, or run `quantum-scan` with no arguments" in str(info.value)


@pytest.mark.parametrize(
    ("name", "language"),
    [
        ("a.py", "python"),
        ("a.pyi", "python"),
        ("a.js", "javascript"),
        ("a.mjs", "javascript"),
        ("a.cjs", "javascript"),
        ("a.jsx", "javascript"),
        ("a.ts", "typescript"),
        ("a.mts", "typescript"),
        ("a.cts", "typescript"),
        ("a.tsx", "typescript"),
        ("a.PY", "python"),
        ("a.pem", None),
        ("Makefile", None),
    ],
)
def test_language_mapping(tmp_path: Path, name: str, language: str | None) -> None:
    make(tmp_path, name)
    (found,) = walk(tmp_path).files
    assert found.language == language


@pytest.mark.parametrize(
    ("relpath", "kind"),
    [
        ("src/app.py", "source"),
        ("test/a.py", "test"),
        ("tests/a.py", "test"),
        ("pkg/__tests__/a.js", "test"),
        ("spec/a.rb", "test"),
        ("specs/a.rb", "test"),
        ("fixtures/key.pem", "test"),
        ("testdata/key.pem", "test"),
        ("test_data/key.pem", "test"),
        ("pkg/test_thing.py", "test"),
        ("pkg/thing_test.py", "test"),
        ("pkg/a.test.js", "test"),
        ("pkg/a.test.tsx", "test"),
        ("pkg/a.spec.ts", "test"),
        ("pkg/a.spec.jsx", "test"),
        ("example/a.py", "example"),
        ("examples/a.py", "example"),
        ("sample/a.py", "example"),
        ("samples/a.py", "example"),
        ("demo/a.py", "example"),
        ("docs/a.py", "example"),
        ("tests/examples/a.py", "test"),
        ("src/testing.py", "source"),
        ("src/contest.py", "source"),
        ("src/a.test.py", "source"),
        ("test.py", "source"),
        ("src/latest/a.py", "source"),
    ],
)
def test_path_kind(relpath: str, kind: str) -> None:
    assert classify_path(relpath) == kind


def test_path_kind_on_walked_files(tmp_path: Path) -> None:
    make(tmp_path, "tests/t.py")
    make(tmp_path, "examples/e.py")
    make(tmp_path, "s.py")
    kinds = {f.relpath: f.path_kind for f in walk(tmp_path).files}
    assert kinds == {"examples/e.py": "example", "s.py": "source", "tests/t.py": "test"}


def test_ignore_file_not_applied_by_walker(tmp_path: Path) -> None:
    make(tmp_path, ".quantum-scan-ignore", "secret.py\n")
    make(tmp_path, "secret.py")
    assert "secret.py" in relpaths(tmp_path)


def test_load_ignore_spec(tmp_path: Path) -> None:
    assert load_ignore_spec(tmp_path) is None
    make(tmp_path, ".quantum-scan-ignore", "# c\nlegacy/\n*.gen.py\n!keep.gen.py\n")
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        spec = load_ignore_spec(tmp_path)
    assert spec is not None
    assert spec.match_file("legacy/a.py")
    assert spec.match_file("x/b.gen.py")
    assert not spec.match_file("keep.gen.py")
    assert not spec.match_file("src/a.py")


def test_load_ignore_spec_for_file_root(tmp_path: Path) -> None:
    make(tmp_path, ".quantum-scan-ignore", "a.py\n")
    target = make(tmp_path, "a.py")
    spec = load_ignore_spec(target)
    assert spec is not None
    assert spec.match_file("a.py")


@pytest.mark.slow
def test_walk_10k_files_fast(tmp_path: Path) -> None:
    for d in range(100):
        sub = tmp_path / f"d{d}"
        sub.mkdir()
        for i in range(100):
            (sub / f"f{i}.py").write_text("import os\n")
    start = time.perf_counter()
    result = walk(tmp_path)
    elapsed = time.perf_counter() - start
    assert len(result.files) == 10_000
    assert elapsed < 3.0


posix_only = pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs POSIX FIFOs")


def run_with_deadline(func, seconds: float = 5.0):  # type: ignore[no-untyped-def]
    """Run func in a thread; fail (instead of hanging the suite) if it does not return."""
    import threading

    box: list[object] = []

    def target() -> None:
        try:
            box.append(func())
        except BaseException as exc:
            box.append(exc)

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(seconds)
    assert not thread.is_alive(), "operation hung"
    if isinstance(box[0], BaseException):
        raise box[0]
    return box[0]


@posix_only
def test_fifo_in_tree_is_special_and_does_not_hang(tmp_path: Path) -> None:
    make(tmp_path, "ok.py")
    os.mkfifo(tmp_path / "pipe.py")
    result = run_with_deadline(lambda: walk(tmp_path))
    assert [f.relpath for f in result.files] == ["ok.py"]
    assert result.skipped == {"special": 1}


@posix_only
def test_fifo_single_file_root(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "p")
    result = run_with_deadline(lambda: walk(tmp_path / "p"))
    assert result.skipped == {"special": 1}


@posix_only
def test_read_bounded_refuses_fifo_device_symlink(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "p")
    target = make(tmp_path, "t.txt", "hi")
    symlink_or_skip(tmp_path / "l.txt", target)
    for path in (tmp_path / "p", Path("/dev/zero"), tmp_path / "l.txt"):
        with pytest.raises(OSError):
            run_with_deadline(lambda path=path: read_bounded(path, 100))
    assert read_bounded(target, 100) == b"hi"
    with pytest.raises(OSError):
        read_bounded(target, 1)


def test_read_source_none_on_refusal(tmp_path: Path) -> None:
    make(tmp_path, "a.py", "x = 1\n")
    (src,) = walk(tmp_path).files
    assert read_source(src) == b"x = 1\n"
    assert read_source(src, max_bytes=2) is None
    src.path.unlink()
    assert read_source(src) is None


@posix_only
def test_read_source_refuses_file_swapped_for_fifo(tmp_path: Path) -> None:
    make(tmp_path, "a.py")
    (src,) = walk(tmp_path).files
    src.path.unlink()
    os.mkfifo(src.path)
    assert run_with_deadline(lambda: read_source(src)) is None


@posix_only
def test_ignore_file_fifo_device_symlink(tmp_path: Path) -> None:
    ignore = tmp_path / ".quantum-scan-ignore"
    os.mkfifo(ignore)
    with pytest.raises(IgnoreFileError):
        run_with_deadline(lambda: load_ignore_spec(tmp_path))
    ignore.unlink()
    ignore.symlink_to("/dev/zero")
    with pytest.raises(IgnoreFileError):
        run_with_deadline(lambda: load_ignore_spec(tmp_path))
    ignore.unlink()
    real = make(tmp_path, "real.txt", "a.py\n")
    ignore.symlink_to(real)
    with pytest.raises(IgnoreFileError):
        load_ignore_spec(tmp_path)


def test_ignore_file_too_big(tmp_path: Path) -> None:
    make(tmp_path, ".quantum-scan-ignore", b"a\n" * 200_000)
    with pytest.raises(IgnoreFileError, match="KiB"):
        load_ignore_spec(tmp_path)


def test_ignore_file_too_many_lines(tmp_path: Path) -> None:
    make(tmp_path, ".quantum-scan-ignore", "\n" * 10_001)
    with pytest.raises(IgnoreFileError, match="too many"):
        load_ignore_spec(tmp_path)


def test_ignore_file_not_utf8(tmp_path: Path) -> None:
    make(tmp_path, ".quantum-scan-ignore", b"\xff\xfe\x00bad\n")
    with pytest.raises(IgnoreFileError, match="UTF-8"):
        load_ignore_spec(tmp_path)


def test_ignore_file_bom_ok(tmp_path: Path) -> None:
    make(tmp_path, ".quantum-scan-ignore", b"\xef\xbb\xbflegacy/\n")
    spec = load_ignore_spec(tmp_path)
    assert spec is not None
    assert spec.match_file("legacy/a.py")


def test_ignore_file_bad_pattern_names_line(tmp_path: Path) -> None:
    # A lone backslash is rejected by gitignore pattern parsing (pathspec >= 0.12).
    make(tmp_path, ".quantum-scan-ignore", "ok/\n\\\n")
    with pytest.raises(IgnoreFileError) as excinfo:
        load_ignore_spec(tmp_path)
    message = str(excinfo.value)
    assert isinstance(excinfo.value, ScanPathError)
    assert ".quantum-scan-ignore" in message
    assert "line 2" in message
    assert "fix or delete that line" in message
