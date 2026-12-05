"""Redaction of secrets from text that may be shown or stored (snippets, reports).

Key material and credentials must never reach a Finding, report or log (CLAUDE.md trust
rules). `redact_snippet` is deliberately aggressive: a false redaction only shortens a
snippet, a miss leaks a secret.

Residual risk: short, identifier-shaped literals in positional arguments may remain
visible (e.g. `f("hunter")`), as may secrets in non-ASCII quotes.
"""

from __future__ import annotations

import re

SNIPPET_MAX_LINES = 3
SNIPPET_MAX_CHARS = 200
_PRE_LIMIT = 8_000  # never run the regexes over more than this

_PEM = re.compile(r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----.*?(?:-----END \1-----|\Z)", re.DOTALL)
_URL_USERINFO = re.compile(r"([A-Za-z][A-Za-z0-9+.-]{0,31}://)[^\s/@\"'`]+@")
_SENSITIVE = re.compile(
    r"""
    (
      (?:(?:pass(?:word|wd|code)?|secret|token|api[_-]?key|private[_-]?key|credential|auth)
         [\w-]{0,32}
       |(?<![A-Za-z0-9])(?:pwd|pin|seed|salt|key)(?![A-Za-z0-9]))
      ["']?\s*[=:]\s*
    )
    (?:
        (?P<q>"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)
      | (?P<open>["'`][^\n]*)
      | (?!(?:new\s+|await\s+)?[A-Za-z_$][\w.$]*\()
        (?:(?:Bearer|Basic|Token)\s+)?[^\s,;)\]}]+
    )
    """,
    re.VERBOSE | re.IGNORECASE,
)
_TOKENS = re.compile(
    r"""
    (?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]+
    | A(?:KIA|SIA)[0-9A-Z]{8,}
    | gh[pousr]_[A-Za-z0-9]{8,}
    | github_pat_[A-Za-z0-9_]+
    | xox[abpr]-[A-Za-z0-9-]+
    | AIza[0-9A-Za-z_-]{10,}
    | eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]*)?
    """,
    re.VERBOSE,
)
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_HEX = re.compile(r"(?<![0-9A-Za-z])[0-9a-fA-F]{20,}(?![0-9A-Za-z])")
_NUM = r"(?:0[xX][0-9a-fA-F]+|\d+)"
_NUM_LIST = re.compile(rf"[\[({{]\s*(?:{_NUM}\s*,\s*){{7,}}{_NUM}\s*,?\s*[\])}}]")
_ALLOWED_LITERAL = re.compile(r"[A-Za-z][A-Za-z0-9_.:/+-]{0,23}")
_SECRET_FLAG = re.compile(
    r"-{1,2}[\w-]*(?:pass|pwd|token|secret|key|auth|credential|seed|salt|pin)[\w-]*",
    re.IGNORECASE,
)
_MAX_ALLOWED_DIGIT_RUNS = 2
_MAX_ALLOWED_DIGITS = 6
_PREFIX = re.compile(r"(?<![A-Za-z0-9_])[bBrRuUfF]{1,2}$")


def _allowed(body: str) -> bool:
    """Short identifier-like literal (algorithm/curve/mode names) with few digits."""
    if not _ALLOWED_LITERAL.fullmatch(body):
        return False
    digits = re.findall(r"\d+", body)
    return len(digits) <= _MAX_ALLOWED_DIGIT_RUNS and sum(map(len, digits)) <= _MAX_ALLOWED_DIGITS


def _pem(match: re.Match[str]) -> str:
    return "-----BEGIN … PRIVATE KEY----- [REDACTED] -----END … PRIVATE KEY-----"


def _sensitive(match: re.Match[str]) -> str:
    quoted = match.group("q") is not None or match.group("open") is not None
    return match.group(1) + ('"…"' if quoted else "…")


def _base64(match: re.Match[str]) -> str:
    run = match.group(0)
    mixed = run.lower() != run and run.upper() != run
    if len(run) >= 40 or mixed or any(c.isdigit() for c in run):
        return "[REDACTED]"
    return run


def _literal_end(text: str, start: int, quote: str, triple: bool) -> int:
    """Index just past the closing quote, or -1 if the literal never closes."""
    i = start + (3 if triple else 1)
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if triple:
            if text.startswith(quote * 3, i):
                return i + 3
        elif ch == quote:
            return i + 1
        elif ch == "\n" and quote != "`":
            return -1
        i += 1
    return -1


def _scan_literals(text: str) -> str:
    """Keep only short identifier-like string literals; blank every other literal.

    An unterminated quote blanks everything to the end of the line (to the end of the text
    for triple-quoted and template literals). Single linear pass.
    """
    out: list[str] = []
    after_flag = False  # previous literal was a `--password`-style CLI flag
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch not in "\"'`":
            j = i
            while j < n and text[j] not in "\"'`":
                j += 1
            if text[i:j].strip(" \t\r\n,"):
                after_flag = False
            out.append(text[i:j])
            i = j
            continue
        triple = text.startswith(ch * 3, i) and ch != "`"
        end = _literal_end(text, i, ch, triple)
        prefix = _PREFIX.search(out[-1][-3:]) if out else None
        if prefix:
            out[-1] = out[-1][: len(out[-1]) - len(prefix.group(0))]
        if end == -1:
            eol = text.find("\n", i)
            end = n if (triple or ch == "`" or eol == -1) else eol
            out.append('"…"')
            i = end
            continue
        body = text[i + (3 if triple else 1) : end - (3 if triple else 1)]
        if not triple and _allowed(body) and not prefix and not after_flag:
            out.append(text[i:end])
        else:
            out.append('"…"')
        after_flag = _SECRET_FLAG.fullmatch(body) is not None
        i = end
    return "".join(out)


def redact_snippet(text: str) -> str:
    """Remove secrets from `text`: private-key blocks, URL credentials, values bound to
    sensitive names, every string literal except short identifier-like ones (algorithm and
    curve names), long numeric lists, known token formats and long base64/hex runs.
    Apply BEFORE truncating."""
    text = text[:_PRE_LIMIT]
    text = _PEM.sub(_pem, text)
    text = _URL_USERINFO.sub(lambda m: f"{m.group(1)}…@", text)
    text = _SENSITIVE.sub(_sensitive, text)
    text = _scan_literals(text)
    text = _NUM_LIST.sub(lambda m: m.group(0)[0] + "…" + m.group(0)[-1], text)
    text = _TOKENS.sub("[REDACTED]", text)
    text = _BASE64_RUN.sub(_base64, text)
    return _HEX.sub("[REDACTED]", text)


def make_snippet(lines: list[str], start: int, end: int) -> str:
    """Redacted, stripped source lines `start..end` (1-based): <= 3 lines, <= 200 chars."""
    picked = lines[max(start - 1, 0) : max(end, start)]
    text = redact_snippet("\n".join(picked))
    shown = [ln.strip() for ln in text.split("\n") if ln.strip()][:SNIPPET_MAX_LINES]
    out = "\n".join(shown)
    return out if len(out) <= SNIPPET_MAX_CHARS else out[: SNIPPET_MAX_CHARS - 1] + "…"


_STRING_LITERAL = re.compile(
    r"\"\"\".*?\"\"\"|'''.*?'''|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`",
    re.DOTALL,
)


def mask_strings(text: str) -> str:
    """Replace every string literal with "<str>" (used for fingerprints)."""
    return _STRING_LITERAL.sub('"<str>"', text)
