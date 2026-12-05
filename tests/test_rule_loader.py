from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Any

import pytest
import yaml

from quantum_scan.models import Confidence, Severity
from quantum_scan.rule_loader import RuleError, load_rules

FIXTURES = Path(__file__).parent / "fixtures" / "rules"


def valid_rule(**overrides: Any) -> dict[str, Any]:
    data = yaml.safe_load((FIXTURES / "valid.yaml").read_text())
    data.update(overrides)
    return data


def write(directory: Path, name: str, data: dict[str, Any] | str) -> Path:
    path = directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else yaml.safe_dump(data))
    return path


def load_error(tmp_path: Path, data: dict[str, Any] | str) -> str:
    write(tmp_path, "r.yaml", data)
    with pytest.raises(RuleError) as info:
        load_rules([tmp_path])
    return str(info.value)


def test_valid_fixture_loads() -> None:
    (rule,) = load_rules([FIXTURES])
    assert rule.id == "py.example.rsa-keygen"
    assert rule.severity is Severity.HIGH
    assert rule.confidence is Confidence.HIGH
    assert rule.languages == ("python",)
    assert rule.crypto.algorithm == "RSA"
    assert rule.match[0].call == "example.rsa.generate_private_key"
    assert rule.match[0].args[0].regex == "^\\d+$"
    assert rule.match[0].capture["key_size"].position == 1
    assert rule.match[1].prefilter == ("generate_private_key",)
    assert isinstance(rule.references, tuple)
    assert rule.exclude_if_file_matches
    assert rule.source_file.endswith("rules/valid.yaml")


def test_default_dir_loads_and_is_sorted() -> None:
    rules = load_rules()
    assert [r.id for r in rules] == sorted(r.id for r in rules)


def test_empty_dir_returns_empty(tmp_path: Path) -> None:
    assert load_rules([tmp_path]) == []


def test_recurses_and_sorts(tmp_path: Path) -> None:
    write(tmp_path, "b/z.yml", valid_rule(id="py.x.zeta"))
    write(tmp_path, "a/a.yaml", valid_rule(id="py.x.alpha"))
    write(tmp_path, "notes.txt", "ignored")
    assert [r.id for r in load_rules([tmp_path])] == ["py.x.alpha", "py.x.zeta"]


def test_error_message_format(tmp_path: Path) -> None:
    msg = load_error(tmp_path, valid_rule(severity="hgh"))
    assert msg.endswith(
        "rule 'py.example.rsa-keygen': field 'severity' is 'hgh'; "
        "use one of: critical, high, medium, low, info"
    )
    assert msg.startswith(f"{tmp_path.name}/r.yaml: ")


@pytest.mark.parametrize(
    ("overrides", "needle"),
    [
        ({"id": "Bad_ID"}, "field 'id'"),
        ({"id": "nodots"}, "field 'id'"),
        ({"title": ""}, "field 'title'"),
        ({"message": "  "}, "field 'message'"),
        ({"why": 3}, "field 'why'"),
        ({"fix": ""}, "field 'fix'"),
        ({"confidence": "sure"}, "field 'confidence'"),
        ({"languages": ["cobol"]}, "field 'languages'"),
        ({"languages": []}, "field 'languages'"),
        ({"languages": "python"}, "field 'languages'"),
        ({"quantum_exposure": "soon"}, "field 'quantum_exposure'"),
        ({"crypto": {"algorithm": "ROT13"}}, "field 'crypto.algorithm'"),
        ({"crypto": {"primitive": "x"}}, "field 'crypto.primitive'"),
        ({"crypto": {"usage": "x"}}, "field 'crypto.usage'"),
        ({"crypto": {"bogus": 1}}, "field 'crypto.bogus'"),
        ({"crypto": "RSA"}, "field 'crypto'"),
        ({"bogus": 1}, "field 'bogus'"),
        ({"references": ["ftp://x"]}, "field 'references[0]'"),
        ({"references": "https://x"}, "field 'references'"),
        ({"compliance": [1]}, "field 'compliance[0]'"),
        ({"exclude_if_file_matches": ["("]}, "field 'exclude_if_file_matches[0]'"),
        ({"match": {"all": []}}, "field 'match.all'"),
        ({"match": {"any": []}}, "field 'match.any'"),
        ({"match": {"any": [{"call": "a.b", "query": "(x)"}]}}, "exactly one of"),
        ({"match": {"any": [{}]}}, "exactly one of"),
        ({"match": {"any": [{"query": "(call) @match"}]}}, "prefilter"),
        ({"match": {"any": [{"query": "(call) @match", "prefilter": []}]}}, "prefilter"),
        ({"match": {"any": [{"call": "a.b", "zzz": 1}]}}, "match.any[0].zzz"),
        ({"match": {"any": [{"call": "a.b", "args": [{"regex": "x"}]}]}}, "neither 'name'"),
        (
            {
                "match": {
                    "any": [{"call": "a.b", "args": [{"name": "k", "equals": 1, "regex": "x"}]}]
                }
            },
            "keep only one of",
        ),
        (
            {"match": {"any": [{"call": "a.b", "args": [{"name": "k", "regex": "["}]}]}},
            "args[0].regex",
        ),
        (
            {"match": {"any": [{"call": "a.b", "args": [{"name": "k", "if_missing": "x"}]}]}},
            "if_missing",
        ),
        (
            {"match": {"any": [{"call": "a.b", "args": [{"position": -1}]}]}},
            "args[0].position",
        ),
        (
            {"match": {"any": [{"call": "a.b", "args": [{"name": "k", "one_of": []}]}]}},
            "one_of",
        ),
        (
            {"match": {"any": [{"call": "a.b", "capture": {"size": {"name": "k"}}}]}},
            "not a capturable value",
        ),
        (
            {"match": {"any": [{"call": "a.b", "capture": {"key_size": {}}}]}},
            "neither 'name'",
        ),
    ],
)
def test_validation_errors(tmp_path: Path, overrides: dict[str, Any], needle: str) -> None:
    msg = load_error(tmp_path, valid_rule(**overrides))
    assert needle in msg
    assert "r.yaml" in msg


def test_missing_required_keys(tmp_path: Path) -> None:
    data = valid_rule()
    del data["severity"]
    del data["fix"]
    msg = load_error(tmp_path, data)
    assert "field 'severity' is missing" in msg
    assert "field 'fix' is missing" in msg


def test_collects_all_errors_in_file(tmp_path: Path) -> None:
    msg = load_error(tmp_path, valid_rule(severity="x", confidence="y", title=""))
    assert len(msg.splitlines()) == 3


def test_valid_arg_forms(tmp_path: Path) -> None:
    clause = {
        "call": "a.b",
        "args": [
            {"position": 2, "path": ["algorithm"], "one_of": ["RS256", 3]},
            {"name": "k", "equals": True, "if_missing": "match"},
            {"name": "c", "call": "x.y"},
        ],
    }
    write(tmp_path, "r.yaml", valid_rule(match={"any": [clause]}))
    (rule,) = load_rules([tmp_path])
    assert rule.match[0].args[0].path == ("algorithm",)
    assert rule.match[0].args[0].one_of == ("RS256", 3)
    assert rule.match[0].args[1].if_missing == "match"


def test_duplicate_ids_across_files(tmp_path: Path) -> None:
    write(tmp_path, "a.yaml", valid_rule())
    write(tmp_path, "sub/b.yaml", valid_rule())
    with pytest.raises(RuleError) as info:
        load_rules([tmp_path])
    msg = str(info.value)
    assert "duplicates" in msg
    assert "unique id" in msg
    assert "sub/b.yaml" in msg


def test_python_object_tag_rejected(tmp_path: Path) -> None:
    marker = tmp_path / "pwned"
    text = f"id: !!python/object/apply:pathlib.Path.touch [{marker.as_posix()!r}]\n"
    msg = load_error(tmp_path, text)
    assert "unsafe YAML" in msg
    assert not marker.exists()


def test_invalid_yaml_and_non_mapping(tmp_path: Path) -> None:
    assert "invalid or unsafe YAML" in load_error(tmp_path, "a: [unclosed")
    assert "mapping" in load_error(tmp_path, "- a\n- b\n")


def test_missing_dir(tmp_path: Path) -> None:
    with pytest.raises(RuleError, match="not found"):
        load_rules([tmp_path / "nope"])


def deadline(func: Any, seconds: float = 10.0) -> None:
    box: list[BaseException | None] = []

    def target() -> None:
        try:
            func()
            box.append(None)
        except BaseException as exc:
            box.append(exc)

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(seconds)
    assert not thread.is_alive(), "operation hung"
    if box[0] is not None:
        raise box[0]


def test_alias_bomb_rejected_fast(tmp_path: Path) -> None:
    lines = ["a: &a [x, x, x, x, x, x, x, x, x]"]
    for i in range(2, 12):
        prev = chr(ord("a") + i - 2)
        cur = chr(ord("a") + i - 1)
        lines.append(f"{cur}: &{cur} [{', '.join(['*' + prev] * 9)}]")
    write(tmp_path, "bomb.yaml", "\n".join(lines) + "\n")
    with pytest.raises(RuleError, match="anchors/aliases"):
        deadline(lambda: load_rules([tmp_path]))


def test_alias_in_rule_field_never_reprd(tmp_path: Path) -> None:
    data = "x: &a [1, 2]\n" + "severity: *a\n"
    msg = load_error(tmp_path, data)
    assert "anchors/aliases" in msg


def test_short_never_reprs_containers(tmp_path: Path) -> None:
    msg = load_error(tmp_path, valid_rule(title=["x"] * 1000, library="y" * 500))
    assert "a list with 1000 items" in msg
    assert len(msg) < 600


def test_deep_nesting_rejected(tmp_path: Path) -> None:
    text = "id: " + "[" * 100_000 + "]" * 100_000 + "\n"
    msg = load_error(tmp_path, text)
    assert "r.yaml" in msg


def test_oversized_rule_file(tmp_path: Path) -> None:
    text = "# " + "a" * 300_000 + "\n" + yaml.safe_dump(valid_rule())
    assert "KiB" in load_error(tmp_path, text)


def test_duplicate_key_in_mapping(tmp_path: Path) -> None:
    text = yaml.safe_dump(valid_rule()) + "severity: low\n"
    msg = load_error(tmp_path, text)
    assert "duplicate key 'severity'" in msg
    assert "line" in msg


def test_tab_syntax_error_has_position_and_hint(tmp_path: Path) -> None:
    msg = load_error(tmp_path, "id: x\nmatch:\n\t- a\n")
    assert "line 3" in msg
    assert "spaces, not tabs" in msg


def test_plain_syntax_error_hint(tmp_path: Path) -> None:
    msg = load_error(tmp_path, "a: [unclosed")
    assert "line" in msg
    assert "check the YAML syntax at that line" in msg


def test_id_trailing_newline_rejected(tmp_path: Path) -> None:
    assert "field 'id'" in load_error(tmp_path, valid_rule(id="py.x.rsa\n"))


def test_url_trailing_newline_rejected(tmp_path: Path) -> None:
    assert "references[0]" in load_error(tmp_path, valid_rule(references=["https://x.y\n"]))


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs POSIX non-root")
def test_unreadable_rule_subdir_is_an_error(tmp_path: Path) -> None:
    write(tmp_path, "ok.yaml", valid_rule())
    locked = tmp_path / "locked"
    write(locked, "x.yaml", valid_rule(id="py.x.other"))
    locked.chmod(0)
    try:
        with pytest.raises(RuleError, match="cannot read this rules folder"):
            load_rules([tmp_path])
    finally:
        locked.chmod(0o755)


def test_symlinked_rule_file_is_an_error(tmp_path: Path) -> None:
    real = write(tmp_path / "real", "a.yaml", valid_rule())
    rules = tmp_path / "rules"
    rules.mkdir()
    try:
        (rules / "link.yaml").symlink_to(real)
    except OSError:
        pytest.skip("symlinks not available")
    with pytest.raises(RuleError, match="symlinked rule files"):
        load_rules([rules])


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs POSIX FIFOs")
def test_fifo_rule_file_does_not_hang(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "pipe.yaml")

    def attempt() -> None:
        with pytest.raises(RuleError):
            load_rules([tmp_path])

    deadline(attempt)


def test_display_path_for_dot_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = tmp_path / "myrules"
    write(folder, "bad.yaml", valid_rule(severity="x"))
    monkeypatch.chdir(folder)
    with pytest.raises(RuleError) as info:
        load_rules([Path()])
    assert str(info.value).startswith("myrules/bad.yaml: ")


@pytest.mark.parametrize(
    ("clause", "needle"),
    [
        ({"call": "*.rsa.generate"}, "wildcard in its first segment"),
        ({"call": "cry*.rsa"}, "wildcard in its first segment"),
        ({"query": "(call) @other", "prefilter": ["x"]}, "no `@match` capture"),
        ({"query": '((identifier) @match (#match? @match "a"))', "prefilter": ["x"]}, "args.regex"),
        ({"query": "(call) @match " + "; pad" * 500, "prefilter": ["x"]}, "longer than 2048"),
        ({"query": "((( @match", "prefilter": ["x"]}, "does not compile"),
    ],
)
def test_call_glob_and_query_validation(
    tmp_path: Path, clause: dict[str, Any], needle: str
) -> None:
    message = load_error(tmp_path, valid_rule(match={"any": [clause]}))
    assert needle in message
    assert "match.any[0]" in message
    assert "rule.yaml" in message or ".yaml" in message


def test_good_glob_and_query_load(tmp_path: Path) -> None:
    clauses = [
        {"call": "cryptography.x509.CertificateBuilder()*.sign"},
        {"query": "(call) @match", "prefilter": ["x"]},
    ]
    write(tmp_path, "ok.yaml", valid_rule(match={"any": clauses}))
    assert len(load_rules([tmp_path])) == 1
