"""Safe, fast file discovery (T1.2).

Security properties: never follows symlinked directories, never returns a file whose real
path lies outside the root, reads at most 8 KiB per file (binary sniff), and never lets an
unreadable file abort the walk.
"""

from __future__ import annotations

import errno
import fnmatch
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

import pathspec

from quantum_scan.models import PathKind
from quantum_scan.scanners.base import SourceFile

IGNORE_FILE_NAME = ".quantum-scan-ignore"
IGNORE_MAX_BYTES = 256 * 1024
IGNORE_MAX_LINES = 10_000
SNIFF_BYTES = 8192

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        "vendor",
        "third_party",
        ".tox",
        ".nox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "site-packages",
        "bower_components",
        ".next",
        ".nuxt",
        "coverage",
        "target",
        "quantum-scan-report",
    }
)

DER_EXTENSIONS = frozenset({".der", ".cer", ".crt", ".cert"})
LOCKFILE_NAMES = frozenset(
    {"poetry.lock", "uv.lock", "pipfile.lock", "package-lock.json", "pnpm-lock.yaml", "yarn.lock"}
)
LOCKFILE_MAX_SIZE = 20_000_000  # lockfiles are big and are read by the dependency scanner

BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tiff", ".ico", ".icns", ".svgz",
        ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".tar", ".zst",
        ".jar", ".war", ".class", ".so", ".dylib", ".dll", ".exe", ".o", ".a", ".lib",
        ".bin", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".mov", ".avi",
        ".mkv", ".wav", ".flac", ".ogg", ".webm", ".pyc", ".pyo", ".wasm", ".whl", ".egg",
        ".sqlite", ".db", ".pickle", ".pkl", ".node",
    }
)  # fmt: skip

_LANGUAGES: dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "typescript",
}

_TEST_DIRS = frozenset(
    {"test", "tests", "__tests__", "spec", "specs", "fixtures", "testdata", "test_data"}
)
_EXAMPLE_DIRS = frozenset({"example", "examples", "sample", "samples", "demo", "docs"})
_TEST_NAME_PATTERNS = (
    "test_*.py",
    "*_test.py",
    "*.test.[jt]s",
    "*.test.[jt]sx",
    "*.spec.[jt]s",
    "*.spec.[jt]sx",
)


class ScanPathError(Exception):
    """The path given to scan cannot be used. The message says what to do."""


class IgnoreFileError(ScanPathError):
    """`.quantum-scan-ignore` is unusable. The message names the line and the fix."""


class UnsafeFileError(OSError):
    """Refused to read: not a regular file, a symlink, or larger than the limit."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind  # "symlink" | "special" | "too-large"


def _open_regular(path: str) -> tuple[int, os.stat_result]:
    """Open without following symlinks or blocking, and check it is a regular file.

    Everything that reads file contents goes through here, so a FIFO/device/symlink swapped
    in after the directory listing cannot hang or leak the scan.
    """
    if os.name == "nt" and os.path.islink(path):
        raise UnsafeFileError("symlink", f"{path} is a symlink")
    flags = os.O_RDONLY
    for name in ("O_NONBLOCK", "O_NOFOLLOW", "O_BINARY", "O_CLOEXEC"):
        flags |= getattr(os, name, 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1)):
            raise UnsafeFileError("symlink", f"{path} is a symlink") from exc
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise UnsafeFileError("special", f"{path} is not a regular file")
    except BaseException:
        os.close(fd)
        raise
    return fd, info


def _read_fd(fd: int, limit: int) -> bytes:
    chunks: list[bytes] = []
    remaining = limit
    while remaining > 0:
        chunk = os.read(fd, min(remaining, 1 << 16))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_bounded(path: Path, max_bytes: int) -> bytes:
    """Read a regular file of at most `max_bytes`; raise `OSError` otherwise."""
    fd, info = _open_regular(os.fspath(path))
    try:
        if info.st_size > max_bytes:
            raise UnsafeFileError("too-large", f"{path} is larger than {max_bytes} bytes")
        data = _read_fd(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if len(data) > max_bytes:
        raise UnsafeFileError("too-large", f"{path} is larger than {max_bytes} bytes")
    return data


def read_source(file: SourceFile, max_bytes: int = 2_000_000) -> bytes | None:
    """Safely read a walked file's bytes; None on any refusal or error."""
    try:
        return read_bounded(file.path, max_bytes)
    except (OSError, ValueError):
        return None


@dataclass(slots=True)
class WalkResult:
    files: list[SourceFile] = field(default_factory=list)
    skipped: dict[str, int] = field(default_factory=dict)

    def skip(self, reason: str) -> None:
        self.skipped[reason] = self.skipped.get(reason, 0) + 1


def classify_path(relpath: str) -> PathKind:
    """'test', 'example' or 'source' from a POSIX relative path."""
    parts = PurePosixPath(relpath).parts
    name = parts[-1]
    if any(p in _TEST_DIRS for p in parts[:-1]) or any(
        fnmatch.fnmatchcase(name, pat) for pat in _TEST_NAME_PATTERNS
    ):
        return "test"
    if any(p in _EXAMPLE_DIRS for p in parts[:-1]):
        return "example"
    return "source"


def language_for(name: str) -> str | None:
    return _LANGUAGES.get(os.path.splitext(name)[1].lower())


def _build_spec(lines: list[str]) -> pathspec.PathSpec[Any]:
    try:
        return pathspec.PathSpec.from_lines("gitignore", lines)  # pathspec >= 1.0
    except KeyError:  # older pathspec only knows the original name
        return pathspec.PathSpec.from_lines("gitwildmatch", lines)


def load_ignore_spec(root: Path) -> pathspec.PathSpec[Any] | None:
    """Parse `<root>/.quantum-scan-ignore` (gitignore syntax); None if there is none.

    Raises `IgnoreFileError` if the file is unsafe, too big, not UTF-8 or has a bad pattern.
    """
    base = root if root.is_dir() else root.parent
    path = base / IGNORE_FILE_NAME
    try:
        raw = read_bounded(path, IGNORE_MAX_BYTES)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise IgnoreFileError(
            f"{IGNORE_FILE_NAME}: cannot use it ({exc}); make it a plain text file under "
            f"{IGNORE_MAX_BYTES // 1024} KiB, or delete it."
        ) from exc
    try:
        lines = raw.decode("utf-8-sig").splitlines()
    except UnicodeDecodeError as exc:
        raise IgnoreFileError(
            f"{IGNORE_FILE_NAME}: not valid UTF-8 (byte {exc.start}); re-save it as UTF-8 text."
        ) from exc
    if len(lines) > IGNORE_MAX_LINES:
        raise IgnoreFileError(
            f"{IGNORE_FILE_NAME}: {len(lines)} lines is too many (max {IGNORE_MAX_LINES}); "
            "use broader patterns."
        )
    for number, line in enumerate(lines, 1):
        try:
            _build_spec([line])
        except Exception as exc:
            raise IgnoreFileError(
                f"{IGNORE_FILE_NAME}: line {number} is not a valid pattern ({exc}); "
                "fix or delete that line."
            ) from exc
    return _build_spec(lines)


def _consider(
    path: str,
    relpath: str,
    max_file_size: int,
    result: WalkResult,
) -> None:
    ext = os.path.splitext(path)[1].lower()
    if ext in BINARY_EXTENSIONS:
        result.skip("binary")
        return
    try:
        fd, info = _open_regular(path)
    except UnsafeFileError as exc:
        result.skip(exc.kind)
        return
    except OSError:
        result.skip("unreadable")
        return
    try:
        limit = (
            LOCKFILE_MAX_SIZE if os.path.basename(path).lower() in LOCKFILE_NAMES else max_file_size
        )
        if info.st_size > max(limit, max_file_size):
            result.skip("too-large")
            return
        head = _read_fd(fd, SNIFF_BYTES)
    except OSError:
        result.skip("unreadable")
        return
    finally:
        os.close(fd)
    if b"\0" in head and ext not in DER_EXTENSIONS:  # .der/.cer/.crt may be binary certificates
        result.skip("binary")
        return
    result.files.append(
        SourceFile(
            path=Path(path),
            relpath=relpath,
            size=info.st_size,
            language=language_for(relpath),
            path_kind=classify_path(relpath),
        )
    )


def _walk_dir(root_real: str, max_file_size: int, result: WalkResult) -> None:
    stack: list[tuple[str, str]] = [(root_real, "")]
    while stack:
        directory, rel_prefix = stack.pop()
        try:
            with os.scandir(directory) as it:
                entries = list(it)
        except OSError:
            result.skip("unreadable")
            continue
        for entry in entries:
            rel = rel_prefix + entry.name
            try:
                if entry.is_symlink():
                    result.skip("symlink")
                elif entry.is_dir(follow_symlinks=False):
                    if entry.name.casefold() in IGNORED_DIRS:
                        result.skip("ignored-dir")
                    else:
                        stack.append((entry.path, rel + "/"))
                elif entry.is_file(follow_symlinks=False):
                    _consider(entry.path, rel, max_file_size, result)
                else:
                    result.skip("special")
            except OSError:
                result.skip("unreadable")


def walk(root: Path, *, max_file_size: int = 2_000_000) -> WalkResult:
    """Collect scannable files under `root` (a directory or one file), sorted by relpath."""
    if not root.exists():
        raise ScanPathError(
            f"Path not found: {root}. Check the path, or run `quantum-scan` with no "
            "arguments to scan the current folder."
        )
    root_real = os.path.realpath(root)
    result = WalkResult()
    if not os.path.isdir(root_real):
        name = os.path.basename(root_real)
        _consider(root_real, name, max_file_size, result)
    else:
        _walk_dir(root_real, max_file_size, result)
    result.files.sort(key=lambda f: f.relpath)
    return result
