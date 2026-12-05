"""Tests for the rule matcher (T1.5)."""

from __future__ import annotations

from quantum_scan.engine.callsite import CallRef, CallSite, Unknown
from quantum_scan.engine.matcher import match_rule, query_sites
from quantum_scan.models import Confidence, CryptoInfo, Severity
from quantum_scan.rule import ArgConstraint, Capture, MatchClause, Rule


def make_rule(*clauses: MatchClause, rule_id: str = "t.rule") -> Rule:
    return Rule(
        id=rule_id,
        title="t",
        languages=("python",),
        library="lib",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        crypto=CryptoInfo(),
        quantum_exposure="harvest-now-decrypt-later",
        match=clauses,
        message="m",
        why="w",
        fix="f",
        references=(),
        compliance=(),
    )


def clause(call: str = "lib.f", *args: ArgConstraint, **caps: Capture) -> MatchClause:
    return MatchClause(call=call, args=args, capture=dict(caps))


def site(name: str = "lib.f", *args: object, **kwargs: object) -> CallSite:
    return CallSite(name=name, args=tuple(args), kwargs=dict(kwargs))  # type: ignore[arg-type]


def hits(rule: Rule, *sites: CallSite) -> int:
    return len(match_rule(rule, list(sites)))


def test_exact_call_and_non_match() -> None:
    rule = make_rule(clause())
    assert hits(rule, site()) == 1
    assert hits(rule, site("lib.g"), site("other.lib.f")) == 0


def test_glob_over_builder_chain() -> None:
    rule = make_rule(clause("certlib.CertificateBuilder()*.sign"))
    chain = "certlib.CertificateBuilder().subject_name().issuer_name().sign"
    assert hits(rule, site(chain), site("certlib.CertificateBuilder().sign")) == 2
    assert hits(rule, site("certlib.CertificateBuilder().sign_other")) == 0
    assert hits(rule, site("xcertlib.CertificateBuilder().sign")) == 0


def test_glob_escapes_regex_chars() -> None:
    rule = make_rule(clause("lib.a+b*"))
    assert hits(rule, site("lib.a+bZ")) == 1
    assert hits(rule, site("lib.aab")) == 0


def test_arg_by_name_then_position() -> None:
    c = ArgConstraint(name="size", position=0, equals=2048)
    rule = make_rule(clause("lib.f", c))
    assert hits(rule, site("lib.f", 2048)) == 1
    assert hits(rule, site("lib.f", 1, size=2048)) == 1  # name wins over position
    assert hits(rule, site("lib.f", 2048, size=1)) == 0


def test_equals_one_of_regex() -> None:
    eq = make_rule(clause("lib.f", ArgConstraint(position=0, equals="RS256")))
    assert hits(eq, site("lib.f", "RS256")) == 1
    assert hits(eq, site("lib.f", "RS2561")) == 0  # full match, not substring
    one = make_rule(clause("lib.f", ArgConstraint(position=0, one_of=("a", 3))))
    assert hits(one, site("lib.f", "a"), site("lib.f", 3), site("lib.f", "b")) == 2
    rx = make_rule(clause("lib.f", ArgConstraint(position=0, regex="^(RS|ES)\\d+$")))
    assert hits(rx, site("lib.f", "ES384"), site("lib.f", "HS256")) == 1
    search = make_rule(clause("lib.f", ArgConstraint(position=0, regex="RSA")))
    assert hits(search, site("lib.f", "xx-RSA-yy")) == 1  # regex is a search


def test_bool_and_numeric_text() -> None:
    rule = make_rule(clause("lib.f", ArgConstraint(position=0, equals=True)))
    assert hits(rule, site("lib.f", True)) == 1
    assert hits(rule, site("lib.f", False)) == 0
    rx = make_rule(clause("lib.f", ArgConstraint(position=0, regex="^\\d+$")))
    assert hits(rx, site("lib.f", 2048), site("lib.f", "abc")) == 1


def test_presence_only_constraint() -> None:
    rule = make_rule(clause("lib.f", ArgConstraint(name="x")))
    assert hits(rule, site("lib.f", x=Unknown())) == 1
    assert hits(rule, site("lib.f")) == 0


def test_path_into_dict() -> None:
    c = ArgConstraint(position=1, path=("algorithm",), regex="^RS")
    rule = make_rule(clause("lib.f", c))
    assert hits(rule, site("lib.f", "k", {"algorithm": "RS256"})) == 1
    assert hits(rule, site("lib.f", "k", {"algorithm": "HS256"})) == 0
    assert hits(rule, site("lib.f", "k", {"other": "RS256"})) == 0
    assert hits(rule, site("lib.f", "k", "RS256")) == 0  # not a dict
    assert hits(rule, site("lib.f", "k", Unknown())) == 0


def test_list_values_match_if_any_element_does() -> None:
    rule = make_rule(clause("lib.f", ArgConstraint(name="algs", one_of=("RS256",))))
    assert hits(rule, site("lib.f", algs=["HS256", "RS256"])) == 1
    assert hits(rule, site("lib.f", algs=["HS256"])) == 0
    assert hits(rule, site("lib.f", algs=[])) == 0


def test_unknown_never_matches_value_constraint() -> None:
    for c in (
        ArgConstraint(position=0, equals="x"),
        ArgConstraint(position=0, one_of=("x",)),
        ArgConstraint(position=0, regex=".*"),
        ArgConstraint(position=0, call="a.b"),
    ):
        assert hits(make_rule(clause("lib.f", c)), site("lib.f", Unknown("v"))) == 0
    rule = make_rule(clause("lib.f", ArgConstraint(position=0, regex=".*")))
    assert hits(rule, site("lib.f", ["a", Unknown()])) == 1  # a known element still counts


def test_if_missing_match() -> None:
    plain = make_rule(clause("lib.f", ArgConstraint(name="alg", equals="x")))
    lenient = make_rule(clause("lib.f", ArgConstraint(name="alg", equals="x", if_missing="match")))
    assert hits(plain, site("lib.f")) == 0
    assert hits(lenient, site("lib.f")) == 1
    assert hits(lenient, site("lib.f", alg="y")) == 0  # present but wrong: no match


def test_callref_last_segment_for_value_constraints() -> None:
    ref = CallRef("jose.constants.ALGORITHMS.RS256")
    for c in (
        ArgConstraint(name="algorithm", equals="RS256"),
        ArgConstraint(name="algorithm", one_of=("ES256", "RS256")),
        ArgConstraint(name="algorithm", regex="^RS\\d+$"),
    ):
        assert hits(make_rule(clause("lib.f", c)), site("lib.f", algorithm=ref)) == 1
    nope = ArgConstraint(name="algorithm", equals="jose.constants.ALGORITHMS.RS256")
    assert hits(make_rule(clause("lib.f", nope)), site("lib.f", algorithm=ref)) == 0


def test_call_constraint_uses_full_name() -> None:
    ref = CallRef("cryptography.hazmat.primitives.asymmetric.ec.SECP256R1")
    full = ArgConstraint(position=0, call="cryptography.hazmat.primitives.asymmetric.ec.SECP256R1")
    tail = ArgConstraint(position=0, call="ec.SECP256R1")
    wrong = ArgConstraint(position=0, call="ec.SECP384R1")
    for c, expected in ((full, 1), (tail, 1), (wrong, 0)):
        assert hits(make_rule(clause("lib.f", c)), site("lib.f", ref)) == expected
    assert hits(make_rule(clause("lib.f", tail)), site("lib.f", "ec.SECP256R1")) == 0


def test_all_constraints_must_hold() -> None:
    rule = make_rule(
        clause(
            "lib.f",
            ArgConstraint(position=0, equals=1),
            ArgConstraint(position=1, equals=2),
        )
    )
    assert hits(rule, site("lib.f", 1, 2)) == 1
    assert hits(rule, site("lib.f", 1, 3)) == 0


def test_captures() -> None:
    rule = make_rule(
        clause(
            "lib.f",
            key_size=Capture(position=0),
            curve=Capture(name="curve"),
        )
    )
    ((_, caps),) = match_rule(rule, [site("lib.f", 2048, curve=CallRef("ec.SECP256R1"))])
    assert caps == {"key_size": 2048, "curve": "SECP256R1"}
    ((_, caps),) = match_rule(rule, [site("lib.f", "3072", curve="P-256")])
    assert caps == {"key_size": 3072, "curve": "P-256"}
    ((_, caps),) = match_rule(rule, [site("lib.f", Unknown(), curve=Unknown())])
    assert caps == {}
    ((_, caps),) = match_rule(rule, [site("lib.f", True)])
    assert caps == {}  # bools are not sizes


def test_capture_from_path_and_clause_merge() -> None:
    rule = make_rule(
        clause("lib.f", key_size=Capture(position=0, path=("bits",))),
        clause("lib.*", curve=Capture(position=1)),
    )
    ((_, caps),) = match_rule(rule, [site("lib.f", {"bits": 4096}, "P-384")])
    assert caps == {"key_size": 4096, "curve": "P-384"}


def test_query_clause_makes_pseudo_sites() -> None:
    q = '(call function: (identifier) @fn (#eq? @fn "legacy")) @match'
    rule = make_rule(MatchClause(query=q, prefilter=("legacy",)), rule_id="t.q")
    src = "x = 1\nlegacy(1)\nother(2)\n  é = legacy(3)\n".encode()
    by_rule = query_sites([rule], src, "a.py", "python")
    sites = by_rule["t.q"]
    assert [(s.location.line, s.location.column, s.text) for s in sites] == [
        (2, 1, "legacy(1)"),
        (4, 7, "legacy(3)"),
    ]
    assert [s.name for s, _ in match_rule(rule, sites)] == ["t.q", "t.q"]
    assert hits(rule, site("lib.f")) == 0


def test_query_sites_skips_rules_without_queries_and_bad_queries() -> None:
    plain = make_rule(clause())
    assert query_sites([plain], b"x = 1\n", "a.py", "python") == {}
    bad = make_rule(MatchClause(query="((( @match", prefilter=("x",)), rule_id="t.bad")
    assert query_sites([bad], b"x = 1\n", "a.py", "python") == {}


def test_regex_predicates_in_queries_are_rejected() -> None:
    from quantum_scan.engine.matcher import check_queries

    for pred in ("match?", "not-match?", "any-match?", "any-not-match?"):
        q = f'((identifier) @match (#{pred} @match "^a+$"))'
        rule = make_rule(MatchClause(query=q, prefilter=("a",)), rule_id="t.re")
        reason = check_queries(rule)
        assert reason is not None
        assert "regex predicates are not allowed in rule queries; use args.regex" in reason
        assert query_sites([rule], b"aaa = 1\n", "a.py", "python") == {}
    ok = make_rule(MatchClause(query='((identifier) @match (#eq? @match "a"))', prefilter=("a",)))
    assert check_queries(ok) is None


def test_call_constraint_exactness() -> None:
    bare = make_rule(clause("lib.f", ArgConstraint(position=0, call="OAEP")))
    assert hits(bare, site("lib.f", CallRef("OAEP"))) == 1
    assert hits(bare, site("lib.f", CallRef("evil.OAEP"))) == 0
    full = "cryptography.hazmat.primitives.asymmetric.padding.OAEP"
    pattern = make_rule(clause("lib.f", ArgConstraint(position=0, call=full)))
    assert hits(pattern, site("lib.f", CallRef(full))) == 1
    assert hits(pattern, site("lib.f", CallRef("x.padding.OAEP"))) == 0
    dotted = make_rule(clause("lib.f", ArgConstraint(position=0, call="padding.OAEP")))
    assert hits(dotted, site("lib.f", CallRef(full))) == 1
    assert hits(dotted, site("lib.f", CallRef("evilpadding.OAEP"))) == 0
