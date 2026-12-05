"""The rules shipped in the wheel load cleanly and keep their public ids."""

from __future__ import annotations

from quantum_scan.rule_loader import load_rules

EXPECTED_IDS = {
    "py.cryptography.rsa-keygen",
    "py.pyjwt.asymmetric-sign",
    "js.node-crypto.rsa-keygen",
}


def test_packaged_rules_load_with_expected_ids() -> None:
    ids = {r.id for r in load_rules()}
    assert ids >= EXPECTED_IDS


def test_packaged_rules_have_full_text_and_snippet() -> None:
    rules = {r.id: r for r in load_rules()}
    for rule_id in EXPECTED_IDS:
        rule = rules[rule_id]
        assert rule.message and rule.why and rule.fix
        assert "    " in rule.fix  # copy-paste snippet (indented block)
        assert rule.exclude_if_file_matches
        assert any("nist.gov/pubs/ir/8547/final" in u for u in rule.references)


def test_pyjwt_rule_is_medium_and_admits_unknown_lifetime() -> None:
    rule = {r.id: r for r in load_rules()}["py.pyjwt.asymmetric-sign"]
    assert rule.severity == "medium"
    assert "cannot tell how long" in rule.message


def test_fix_text_starts_with_one_complete_sentence() -> None:
    for rule in load_rules():
        lines = rule.fix.splitlines()
        assert lines[0].endswith("."), rule.id
        assert len(lines[0]) <= 100, rule.id
        assert lines[1] == "", rule.id


def test_signing_rules_never_recommend_ml_kem() -> None:
    for rule in load_rules():
        if rule.crypto.primitive == "sign":
            assert "ML-KEM" not in rule.fix, rule.id
