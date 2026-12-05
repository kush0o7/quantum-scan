#!/usr/bin/env python3
"""Scan public GitHub repositories with quantum-scan and write data for manual labeling.

    python scripts/realworld.py                      # the built-in seed list (10 repos)
    python scripts/realworld.py --repos repos.csv    # first column (or `repo` column): owner/name

For every repository it makes a shallow clone (cache OUTSIDE this repo), scans it offline,
and writes `<out>/<owner>__<name>.json` (summary + findings), plus one `sample.csv` of
randomly chosen findings with an empty `tp_fp` column for you to fill in by hand.

Safety, because the repositories are untrusted:
  * clones run with hooks off, symlinks off, no submodules, no LFS download, no prompts;
  * the scan runs in a child process with a time limit; nothing from the repo is executed;
  * private keys are never copied: only repo, path and fingerprint are recorded, and they are
    left out of the labeling sample (they go to the disclosure list instead);
  * the cache and output folders must not be inside the quantum-scan repository.

Precision is NOT claimed from this script: the `tp_fp` column is empty until a person
fills it in.
"""

# ruff: noqa: S603, S607, S311
# (git and the child scan run with fixed argument lists, never a shell; the shuffle is not security)
from __future__ import annotations

import argparse
import csv
import json
import os
import random
import re
import subprocess
import sys
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SEED_REPOS = [
    "paramiko/paramiko",
    "jpadilla/pyjwt",
    "auth0/node-jsonwebtoken",
    "panva/jose",
    "pallets/flask",
    "expressjs/express",
    "psf/requests",
    "certbot/certbot",
    "fastapi/full-stack-fastapi-template",
    "nextauthjs/next-auth",
]
REPO_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9._-]+$")
PRIVATE_KEY_RULE = "any.private-key.committed"
TRUST_STORE_RULE = "any.certificate.trust-store"
CLONE_TIMEOUT = 300
SCAN_TIMEOUT = 900
SNIPPET_MAX = 200
DEFAULT_CACHE = Path.home() / ".cache" / "quantum-scan-realworld"

# Heuristic text search for post-quantum / hybrid usage (reported separately, never a finding).
PQ_PATTERN = re.compile(
    rb"(ml[-_]?kem|ml[-_]?dsa|slh[-_]?dsa|x25519mlkem|x25519kyber|sntrup|kyber|dilithium"
    rb"|sphincs|liboqs|pqcrypto|\boqs\b)",
    re.IGNORECASE,
)
PQ_SUFFIXES = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".c", ".h",
    ".cpp", ".conf", ".cfg", ".yaml", ".yml", ".toml", ".json", ".tf", ".md", ".txt", ".env",
}  # fmt: skip
PQ_SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__"}
PQ_MAX_FILE = 512 * 1024
PQ_MAX_FILES = 20000


def die(message: str) -> None:
    print(f"realworld: {message}", file=sys.stderr)
    raise SystemExit(2)


def outside_repo(path: Path, what: str) -> Path:
    """Refuse to put clones or results inside the quantum-scan repository."""
    path = path.expanduser().resolve()
    repo = Path(__file__).resolve().parents[1]
    if path == repo or repo in path.parents:
        die(f"{what} {path} is inside the quantum-scan repository. Pick a folder outside it.")
    return path


def slug_dir(repo: str) -> str:
    return repo.replace("/", "__")


def read_repos(path: Path | None) -> list[str]:
    if path is None:
        return list(SEED_REPOS)
    repos: list[str] = []
    with path.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.reader(handle))
    header = [c.strip().lower() for c in rows[0]] if rows else []
    column = header.index("repo") if "repo" in header else 0
    for row in rows[1:] if "repo" in header else rows:
        if not row or row[0].lstrip().startswith("#"):
            continue
        name = row[column].strip()
        if not REPO_NAME.match(name):
            die(f"{path}: {name!r} is not an owner/name repository")
        if name not in repos:
            repos.append(name)
    return repos


def git_env() -> dict[str, str]:
    env = dict(os.environ)
    env.update(GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1", GIT_CONFIG_NOSYSTEM="1")
    return env


def clone(repo: str, cache: Path) -> tuple[Path, str]:
    """Shallow clone into the cache (reused when already there). Returns (folder, commit sha)."""
    target = cache / slug_dir(repo)
    if not (target / ".git").is_dir():
        cache.mkdir(parents=True, exist_ok=True)
        command = [
            "git", "-c", "core.hooksPath=/dev/null", "-c", "core.symlinks=false",
            "-c", "core.fsmonitor=false", "-c", "protocol.file.allow=never",
            "clone", "--depth", "1", "--single-branch", "--no-tags",
            "--no-recurse-submodules", f"https://github.com/{repo}.git", str(target),
        ]  # fmt: skip
        subprocess.run(
            command, check=True, capture_output=True, timeout=CLONE_TIMEOUT, env=git_env()
        )
    sha = subprocess.run(
        ["git", "-C", str(target), "rev-parse", "HEAD"],
        check=True, capture_output=True, text=True, timeout=30, env=git_env(),
    ).stdout.strip()  # fmt: skip
    return target, sha


def find_pq_usage(root: Path) -> dict[str, Any]:
    """Which files mention ML-KEM / ML-DSA / Kyber / hybrid names (a text search, not proof)."""
    hits: Counter[str] = Counter()
    files: list[str] = []
    seen = 0
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = [d for d in dirs if d not in PQ_SKIP_DIRS]
        for name in names:
            path = Path(folder, name)
            if path.suffix.lower() not in PQ_SUFFIXES or path.is_symlink():
                continue
            seen += 1
            if seen > PQ_MAX_FILES:
                return {"used": bool(hits), "tokens": dict(hits), "files": files, "capped": True}
            try:
                with path.open("rb") as handle:
                    data = handle.read(PQ_MAX_FILE)
            except OSError:
                continue
            found = {
                m.group(0).lower().decode("ascii", "replace") for m in PQ_PATTERN.finditer(data)
            }
            if found:
                hits.update(found)
                if len(files) < 10:
                    files.append(str(path.relative_to(root)))
    return {"used": bool(hits), "tokens": dict(hits), "files": files, "capped": False}


def family(algorithm: str, text: str) -> str:
    """RSA / ECC / DH / Ed25519 / X25519 / unknown, from the rule's algorithm or the snippet."""
    table = {"RSA": "RSA", "ECDSA": "ECC", "ECDH": "ECC", "EC": "ECC", "DSA": "DH",
             "DH": "DH", "EdDSA": "Ed25519", "X25519": "X25519", "X448": "X25519"}  # fmt: skip
    if algorithm in table:
        return table[algorithm]
    low = text.lower()
    for needle, name in (
        ("ed25519", "Ed25519"), ("x25519", "X25519"), ("rsa", "RSA"),
        ("ecdsa", "ECC"), ("ecdh", "ECC"), ("secp", "ECC"), ("prime256", "ECC"),
        ("curve", "ECC"), ("diffie", "DH"), ("dh-group", "DH"), ("dhparam", "DH"),
        ("ec", "ECC"),
    ):  # fmt: skip
        if needle == "ec":
            if re.search(r"\bec\b", low):
                return name
        elif needle in low:
            return name
    return "unknown"


def tidy(text: str) -> str:
    """One line, no control characters, shortened (the scanner already redacted secrets)."""
    flat = " ".join(re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", text).split())
    return flat if len(flat) <= SNIPPET_MAX else flat[: SNIPPET_MAX - 1] + "…"


def csv_safe(text: str) -> str:
    """Stop spreadsheet programs from treating a cell as a formula."""
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


# ---------------------------------------------------------------- scan (child process) ----


def scan_folder(folder: Path) -> dict[str, Any]:
    """Run quantum-scan on a folder; return a JSON-ready summary."""
    from quantum_scan.scan import run_scan
    from quantum_scan.scoring import grade, score, scored

    result = run_scan(folder)
    active = result.active
    counted = scored(active)
    findings: list[dict[str, Any]] = []
    for f in sorted(active, key=lambda x: (x.location.path, x.location.line, x.rule_id)):
        is_key = f.rule_id == PRIVATE_KEY_RULE
        kind = (
            "private_key" if is_key else "trust_store" if f.rule_id == TRUST_STORE_RULE else f.kind
        )
        findings.append(
            {
                "kind": kind,
                "rule_id": f.rule_id,
                "severity": f.severity.value,
                "algorithm": family(f.crypto.algorithm, f"{f.title} {f.snippet}"),
                "library": f.library,
                "path": f.location.path,
                "line": f.location.line,
                "path_kind": f.risk.path_kind,
                "fingerprint": f.fingerprint,
                # Key findings carry only the tool's own fingerprint text, never key material.
                "snippet": "" if is_key else tidy(f.snippet),
            }
        )
    by_kind = Counter(x["kind"] for x in findings)
    value = score(result.findings)
    return {
        "tool_version": result.tool_version,
        "rules_version": result.rules_version,
        "files_checked": result.stats.files_checked,
        "files_code": result.stats.files_code,
        "duration_seconds": round(result.stats.duration_seconds, 2),
        "score": value,
        "grade": grade(value),
        "counts_by_kind": {k: by_kind.get(k, 0) for k in
                           ("code", "dependency", "config", "certificate", "trust_store", "private_key")},
        "counts_by_severity": {
            s: sum(1 for f in counted if f.severity.value == s)
            for s in ("critical", "high", "medium", "low", "info")
        },
        "accepted": len(result.accepted),
        "findings": findings,
        "warnings": [tidy(w) for w in result.warnings[:10]],
    }  # fmt: skip


def scan_in_child(folder: Path) -> dict[str, Any]:
    """Scan in a separate process so a hostile repo cannot hang or exhaust this one."""
    done = subprocess.run(
        [sys.executable, "-I", str(Path(__file__).resolve()), "--worker", str(folder)],
        capture_output=True, text=True, timeout=SCAN_TIMEOUT,
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")},
    )  # fmt: skip
    if done.returncode != 0:
        raise RuntimeError(tidy(done.stderr)[-300:] or f"scan exited {done.returncode}")
    data: dict[str, Any] = json.loads(done.stdout)
    return data


# ---------------------------------------------------------------------- driver ----------


def process(repo: str, cache: Path, out: Path) -> dict[str, Any]:
    record: dict[str, Any] = {
        "repo": repo,
        "url": f"https://github.com/{repo}",
        "scanned_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "error": None,
    }
    try:
        folder, sha = clone(repo, cache)
        record["commit"] = sha
        record.update(scan_in_child(folder))
        record["post_quantum"] = find_pq_usage(folder)
    except subprocess.TimeoutExpired:
        record["error"] = "timeout"
    except (subprocess.CalledProcessError, RuntimeError, OSError, ValueError) as err:
        detail = getattr(err, "stderr", b"") or b""
        if isinstance(detail, bytes):
            detail = detail.decode("utf-8", "replace")
        record["error"] = tidy(f"{type(err).__name__}: {detail or err}")[:300]
    (out / f"{slug_dir(repo)}.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
    return record


def write_sample(records: list[dict[str, Any]], path: Path, size: int, seed: int) -> int:
    """A random sample of findings (never private keys) with a blank `tp_fp` column."""
    pool = [
        (r, f)
        for r in records
        if not r.get("error")
        for f in r.get("findings", [])
        if f["kind"] != "private_key"
    ]
    random.Random(seed).shuffle(pool)
    columns = ["repo", "commit", "kind", "rule_id", "severity", "file", "line", "github_url",
               "snippet", "tp_fp", "notes"]  # fmt: skip
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(columns)
        for r, f in pool[:size]:
            link = f"{r['url']}/blob/{r['commit']}/{f['path']}#L{f['line']}"
            row = [
                r["repo"],
                r["commit"],
                f["kind"],
                f["rule_id"],
                f["severity"],
                csv_safe(f["path"]),
                f["line"],
                link,
                csv_safe(f["snippet"]),
                "",
                "",
            ]
            writer.writerow(row)
    return min(size, len(pool))


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--repos", type=Path, help="CSV/text file of owner/name (default: seeds)")
    parser.add_argument("--cache", type=Path, default=DEFAULT_CACHE, help="clone folder")
    parser.add_argument("--out", type=Path, default=DEFAULT_CACHE / "out", help="results folder")
    parser.add_argument("--sample", type=int, default=50, help="findings in sample.csv")
    parser.add_argument("--seed", type=int, default=20261205, help="sample shuffle seed")
    parser.add_argument("--pace", type=float, default=2.0, help="seconds between clones")
    parser.add_argument("--worker", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.worker is not None:  # child process: scan one folder, print JSON
        json.dump(scan_folder(args.worker), sys.stdout)
        return

    cache = outside_repo(args.cache, "cache")
    out = outside_repo(args.out, "output")
    out.mkdir(parents=True, exist_ok=True)
    repos = read_repos(args.repos)
    records: list[dict[str, Any]] = []
    for i, repo in enumerate(repos, start=1):
        started = time.perf_counter()
        record = process(repo, cache, out)
        records.append(record)
        status = (
            record["error"]
            or f"{record['score']}/100 {record['grade']}, {len(record['findings'])} findings"
        )
        print(f"[{i}/{len(repos)}] {repo}: {status} ({time.perf_counter() - started:.1f}s)")
        if i < len(repos):
            time.sleep(args.pace)
    sample = write_sample(records, out / "sample.csv", args.sample, args.seed)
    print(f"wrote {len(records)} repo files and {sample} sample rows to {out}")


if __name__ == "__main__":
    main()
