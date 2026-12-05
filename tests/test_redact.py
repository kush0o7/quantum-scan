"""Redaction of secrets from snippets (T1.5 security re-audit)."""

from __future__ import annotations

import time

import pytest

from quantum_scan.redact import make_snippet, mask_strings, redact_snippet

B64 = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"

# (name, source lines, substrings that must NEVER survive)
LEAKS: list[tuple[str, list[str], list[str]]] = [
    (
        "pem_concat",
        [
            'k = ("-----BEGIN RSA PRIVATE KEY-----\\n"',
            f'  "{B64}"',
            f'  "{B64[::-1]}\\n-----END RSA PRIVATE KEY-----")',
        ],
        [B64[:20], B64[::-1][:20]],
    ),
    (
        "pem_short_parts",
        ['k = "-----BEGIN PRIVATE KEY-----" + "MIIEvQIBADANBgkq" + "hkiG9w0BAQEFAASC"'],
        ["MIIEvQIBADANBgkq", "hkiG9w0BAQEFAASC"],
    ),
    ("dict_key", ['cfg = {"private_key": "' + B64 + '", "n": 2048}'], [B64[:20]]),
    (
        "dict_key_short",
        ['cfg = {"password": "hunter2hunter2", "api_key": "abcd1234efgh5678"}'],
        ["hunter2", "abcd1234"],
    ),
    ("tok39", ['t = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklm"'], ["ABCDEFGHIJ"]),
    ("tok41", ['t = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmno"'], ["ABCDEFGHIJ"]),
    ("url_cred", ['u = "https://admin:S3cr3tP@ss@db.example.com/x"'], ["S3cr3t", "admin"]),
    ("url_cred_unquoted", ["dsn=postgres://svc:Zx9!qL2mPw@10.0.0.5/db"], ["Zx9", "svc:"]),
    ("hex31", ['k = "0123456789abcdef0123456789abcde"'], ["0123456789abcdef"]),
    (
        "hex_unquoted",
        ["k = bytes.fromhex(00112233445566778899aabbccddeeff00112233)"],
        ["00112233445566778899"],
    ),
    (
        "list_bytes",
        ["k = bytes([0x30,0x82,0x01,0x22,0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d])"],
        ["0x30,0x82", "0xf7"],
    ),
    ("int_list", ["k = [48, 130, 1, 34, 48, 13, 6, 9, 42, 134, 72, 134, 247, 13]"], ["134, 72"]),
    (
        "b64_split",
        ['k = "MIIEvQIBADANBgkqhkiG9w0B" "AQEFAASCBKcwggSjAgEAAoIB" "AQC7"'],
        ["MIIEvQIBADANBgkqhkiG9w0B", "AQEFAASCBKcwggSjAgEAAoIB"],
    ),
    ("fstring", ['k = f"{pre}' + B64 + '"'], [B64[:20]]),
    ("bytes_literal", ["k = b'" + B64 + "'"], [B64[:20]]),
    ("jwt_short", ['t="eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc"'], ["eyJhbGci"]),
    ("bearer", ['h = {"Authorization": "Bearer abcdef0123456789abcdef"}'], ["abcdef0123"]),
    ("bearer_unquoted", ["Authorization: Bearer abcdef0123456789abcdef"], ["abcdef0123"]),
    ("aws_secret", ['s = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"'], ["wJalrXUtn"]),
    (
        "pem_triple",
        [
            'k = """-----BEGIN RSA PRIVATE KEY-----',
            "MIIEvQIBADANBgkqhkiG9w0BAQ",
            '-----END RSA PRIVATE KEY-----"""',
        ],
        ["MIIEvQIBADANBgkqhkiG9w0BAQ"],
    ),
    ("pem_ssh", ['k = "-----BEGIN OPENSSH PRIVATE KEY-----\\n' + B64 + '"'], [B64[:20]]),
    ("pem_unquoted", ["-----BEGIN PRIVATE KEY-----", B64], [B64[:20]]),
    ("escaped_quote", ['k = "a\\"' + B64 + '\\"b"'], [B64[:20]]),
    ("js_template", ["const k = `-----BEGIN PRIVATE KEY-----\n" + B64 + "`"], [B64[:20]]),
    ("unterminated", ['k = "short-secret-value and more', "x = 1"], ["short-secret-value"]),
    ("kwarg_password", ["connect(host, password=hunter2hunter2)"], ["hunter2"]),
    ("env_style", ["API_KEY=abcd1234efgh5678"], ["abcd1234"]),
    ("single_quote_secret", ["password = 'p4ssw0rd!'"], ["p4ssw0rd"]),
]


LEAKS += [
    ("positional_alnum", ['jwt.encode(p, "k9Xv2mQ8rT5wZ1nB", algorithm="HS256")'], ["k9Xv2mQ8"]),
    ("alnum23", ['hmac.new(b"Zx9qL2mPw8Rt5vYb3NcK7dF", msg)'], ["Zx9qL2"]),
    ("keyword_key", ['Fernet(key="gAAAAABk-short-key")'], ["gAAAAABk"]),
    ("key_bytes", ['AES.new(key=b"0123456789abcdef", mode=1)'], ["0123456789"]),
    (
        "suffix_names",
        ['db_password = "x1y2z3"', 'DB_PASSWORD="hunter2"', "jwtSecret = 'abc9'"],
        ["x1y2z3", "hunter2", "abc9"],
    ),
    (
        "pwd_family",
        ['pwd = "hunter2"', 'passwd="hunter2"', '"pin": "123456"', 'salt="abcdefgh"'],
        ["hunter2", "123456", "abcdefgh"],
    ),
    ("seed_passcode", ['seed = "correct horse"', "passcode: 1234abcd"], ["correct", "1234abcd"]),
    ("cmd_flag_list", ['run(["--password", "hunter2"])'], ["hunter2"]),
    ("cmd_flag_equals", ['run(["--password=hunter2"])'], ["hunter2"]),
    ("cmd_flag_key", ['run("--key", "abcdefgh")'], ["abcdefgh"]),
]


@pytest.mark.parametrize(("name", "lines", "forbidden"), LEAKS, ids=[c[0] for c in LEAKS])
def test_secrets_do_not_survive(name: str, lines: list[str], forbidden: list[str]) -> None:
    out = make_snippet(lines, 1, len(lines))
    for bad in forbidden:
        assert bad not in out, f"{name}: {bad!r} leaked in {out!r}"


def test_dict_keeps_structure() -> None:
    out = redact_snippet('cfg = {"private_key": "' + B64 + '", "n": 2048}')
    assert out == 'cfg = {"private_key": "…", "n": 2048}'


@pytest.mark.parametrize(
    "line",
    [
        "k = _rsa.generate_private_key(65537, 3072)",
        'jwt.encode(payload, key, algorithm="RS256")',
        "crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })",
        'ec.generate_private_key(ec.SECP256R1(), mode="AES/GCM/NoPadding")',
        "const token = jwt.sign(payload, key, { algorithm: 'RS256' })",
        "h = hashes.SHA256()  # sha-256",
    ],
)
def test_normal_code_stays_readable(line: str) -> None:
    assert make_snippet([line], 1, 1) == line.replace("  # sha-256", "  # sha-256")


def test_non_identifier_literals_blanked_prefixes_dropped() -> None:
    assert redact_snippet('x(f"a{b}", b"1234", r"\\d+", "two words", "")') == (
        'x("…", "…", "…", "…", "…")'
    )
    assert redact_snippet("x('rsa-pss', \"secp256r1\")") == "x('rsa-pss', \"secp256r1\")"


def test_snippet_limits() -> None:
    out = make_snippet(["a", "b", "c", "d", "e"], 1, 5)
    assert out == "a\nb\nc"
    assert len(make_snippet(["f(" + ", ".join(f"v{i}" for i in range(200)) + ")"], 1, 1)) == 200


def test_mask_strings() -> None:
    assert mask_strings("f('a', \"b\", 1)") == 'f("<str>", "<str>", 1)'


@pytest.mark.parametrize(
    "text",
    [
        '"' * 8000,
        "'" * 8000,
        "a" * 8000,
        '"a' * 4000,
        "\\" * 8000,
        "`a" * 4000,
        '"""' * 2600,
        "-----BEGIN PRIVATE KEY-----" * 280,
        "password=" * 900,
        "://" * 2600,
        "0," * 4000,
    ],
)
def test_redaction_is_fast_on_hostile_input(text: str) -> None:
    started = time.perf_counter()
    redact_snippet(text)
    assert time.perf_counter() - started < 0.5


@pytest.mark.parametrize(
    "literal",
    ["RS256", "AES-256-GCM", "secp256r1", "SHA-1", "ml-kem-768", "AES/GCM/NoPadding", "rsa-pss"],
)
def test_algorithm_names_stay_visible(literal: str) -> None:
    assert make_snippet([f'f("{literal}")'], 1, 1) == f'f("{literal}")'


@pytest.mark.parametrize("literal", ["k9Xv2mQ8rT5wZ1nB", "a1b2c3d4", "x1234567"])
def test_digit_heavy_literals_blanked(literal: str) -> None:
    assert literal not in make_snippet([f'f("{literal}")'], 1, 1)


def test_key_size_kwarg_not_over_redacted() -> None:
    assert make_snippet(["generate(key_size=2048)"], 1, 1) == "generate(key_size=2048)"
