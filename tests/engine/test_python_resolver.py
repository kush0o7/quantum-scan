"""Tests for the Python resolver (T1.3)."""

from __future__ import annotations

import time

from quantum_scan.engine.callsite import CallRef, CallSite, Unknown
from quantum_scan.engine.python import resolve_python

RSA_GEN = "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key"


def run(src: str) -> list[CallSite]:
    return resolve_python(src.encode(), "app/x.py")


def names(src: str) -> list[str]:
    return [c.name for c in run(src)]


def test_import_dotted_binds_root() -> None:
    src = "import cryptography.hazmat.primitives.asymmetric.rsa\n"
    src += "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key(65537, 2048)\n"
    assert names(src) == [RSA_GEN]


def test_import_as() -> None:
    src = "import cryptography.hazmat.primitives.asymmetric.rsa as r\nr.generate_private_key()\n"
    assert names(src) == [RSA_GEN]


def test_from_import_and_alias() -> None:
    src = "from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key()\n"
    assert names(src) == [RSA_GEN]
    src = (
        "from cryptography.hazmat.primitives.asymmetric import rsa as r\nr.generate_private_key()\n"
    )
    assert names(src) == [RSA_GEN]
    src = f"from {RSA_GEN.rsplit('.', 1)[0]} import generate_private_key as g\ng(65537, 2048)\n"
    assert names(src) == [RSA_GEN]


def test_single_star_import_resolves_bare_call() -> None:
    src = "from Crypto.PublicKey.RSA import *\ngenerate(2048)\nlen([])\n"
    assert names(src) == ["Crypto.PublicKey.RSA.generate"]


def test_multiple_star_imports_ambiguous() -> None:
    src = "from a import *\nfrom b import *\ngenerate(2048)\n"
    assert names(src) == []


def test_relative_imports_skipped() -> None:
    assert names("from . import rsa\nfrom .keys import gen\nrsa.f()\ngen()\n") == []


def test_imports_anywhere_count() -> None:
    src = """
try:
    import jwt
except ImportError:
    jwt = None

def f():
    from paramiko import RSAKey
    return RSAKey.generate(2048)

if TYPE_CHECKING:
    import cryptography.hazmat.primitives.asymmetric.ec as ec
ec.generate_private_key(ec.SECP256R1())
"""
    assert "paramiko.RSAKey.generate" in names(src)
    assert "cryptography.hazmat.primitives.asymmetric.ec.generate_private_key" in names(src)


def test_dynamic_imports() -> None:
    src = """
import importlib
from importlib import import_module
x = importlib.import_module("cryptography.hazmat.primitives.asymmetric.rsa")
y = __import__("a.b")
z = __import__("c.d", fromlist=["e"])
w = import_module("m.n")
x.generate_private_key()
y.b.f()
z.g()
w.h()
"""
    assert names(src) == [
        "importlib.import_module",
        "importlib.import_module",
        RSA_GEN,
        "a.b.f",
        "c.d.g",
        "m.n.h",
    ]


def test_attribute_chains_and_chained_calls() -> None:
    src = "import x\nx.y.z(1)\nx.f().g()\n"
    assert sorted(names(src)) == ["x.f", "x.f().g", "x.y.z"]


def test_variable_from_call_and_with() -> None:
    src = """
from cryptography.hazmat.primitives.asymmetric import rsa
import paramiko
k = rsa.generate_private_key(65537, 2048)
sig = k.sign(b"x")
with paramiko.Transport(("h", 22)) as t:
    t.connect()
"""
    out = names(src)
    assert f"{RSA_GEN}().sign" in out
    assert "paramiko.Transport().connect" in out


def test_variable_conflict_skipped() -> None:
    src = "import a, b\nk = a.f()\nk = b.g()\nk.sign()\n"
    assert names(src) == ["a.f", "b.g"]


def test_self_attribute_same_class() -> None:
    src = """
from cryptography.hazmat.primitives.asymmetric import rsa
class S:
    def __init__(self):
        self.k = rsa.generate_private_key(65537, 2048)
    def go(self):
        return self.k.sign(b"x")
class T:
    def go(self):
        return self.k.sign(b"x")
"""
    out = names(src)
    assert out.count(f"{RSA_GEN}().sign") == 1


def test_module_constants_substituted() -> None:
    src = """
import jwt
ALG = "RS256"
BITS = 0x800
def f(t, key):
    return jwt.encode(t, key, algorithm=ALG)
"""
    (call,) = run(src)
    assert call.kwargs == {"algorithm": "RS256"}
    assert call.args == (Unknown("t"), Unknown("key"))


def test_constant_assigned_twice_not_substituted() -> None:
    src = 'import jwt\nALG = "RS256"\nALG = "HS256"\njwt.encode(p, k, algorithm=ALG)\n'
    assert run(src)[0].kwargs == {"algorithm": Unknown("ALG")}


def test_parameter_shadows_import() -> None:
    src = """
import rsa
def f(rsa):
    return rsa.generate()
def g():
    return rsa.generate()
"""
    out = run(src)
    assert [c.name for c in out] == ["rsa.generate"]
    assert out[0].location.line == 6


def test_local_def_shadows_import() -> None:
    assert names("import rsa\ndef rsa():\n    pass\nrsa.f()\n") == []


def test_argument_values() -> None:
    src = """
import m
m.f("a" "b", 0x10, 1_000, 1.5, True, None, [1, "x"], (2, 3), {"k": 1}, -4,
    m.g(), m.CONST, f"x{y}", unk, *rest, alg="RS256", **opts)
"""
    call = run(src)[0]
    assert call.name == "m.f"
    assert call.args == (
        "ab",
        16,
        1000,
        1.5,
        True,
        None,
        [1, "x"],
        [2, 3],
        {"k": 1},
        -4,
        CallRef("m.g"),
        CallRef("m.CONST"),
        Unknown('f"x{y}"'),
        Unknown("unk"),
        Unknown("*rest"),
    )
    assert call.kwargs == {"alg": "RS256"}


def test_realistic_crypto_snippets() -> None:
    src = """
from Crypto.PublicKey import RSA
import jwt, paramiko
from cryptography.hazmat.primitives.asymmetric import ec
key = RSA.generate(2048)
tok = jwt.encode({"a": 1}, key.export_key(), algorithm="RS256")
pk = paramiko.RSAKey.generate(4096)
ec.generate_private_key(ec.SECP256R1())
"""
    by_name = {c.name: c for c in run(src)}
    assert by_name["Crypto.PublicKey.RSA.generate"].args == (2048,)
    assert by_name["jwt.encode"].kwargs == {"algorithm": "RS256"}
    assert by_name["paramiko.RSAKey.generate"].args == (4096,)
    ec_call = by_name["cryptography.hazmat.primitives.asymmetric.ec.generate_private_key"]
    assert ec_call.args == (CallRef("cryptography.hazmat.primitives.asymmetric.ec.SECP256R1"),)
    assert "Crypto.PublicKey.RSA.generate().export_key" in by_name


def test_comments_strings_docstrings_not_calls() -> None:
    src = '''
import rsa
"""rsa.generate(2048)"""
# rsa.generate(1024)
x = "rsa.generate(512)"
def f():
    """Docs: rsa.generate(256)"""
'''
    assert names(src) == []


def test_lookalike_symmetric_is_neutral() -> None:
    src = "from Crypto.Cipher import AES\nAES.new(k, AES.MODE_GCM)\n"
    assert names(src) == ["Crypto.Cipher.AES.new"]


def test_unimported_local_variable_not_resolved() -> None:
    assert names("rsa = make()\nrsa.generate(2048)\nprint(1)\n") == []


def test_builtins_and_local_functions_not_emitted() -> None:
    assert names("def f():\n    pass\nf()\nlen([])\nopen('x')\n") == []


def test_broken_syntax_still_resolves_intact_parts() -> None:
    src = "import rsa\nrsa.generate(2048)\nx = = 1\ndef broken(:\nclass (\n"
    assert "rsa.generate" in names(src)


def test_invalid_utf8() -> None:
    src = b"import rsa\nx = '\xff\xfe'\nrsa.generate(2048)\n"
    out = resolve_python(src, "a.py")
    assert [c.name for c in out] == ["rsa.generate"]


def test_non_ascii_columns_are_characters() -> None:
    out = run('import rsa\ns = "héllo"; rsa.generate(1)\n')
    assert out[0].location.column == 14
    assert out[0].location.line == 2


def test_location_and_text() -> None:
    out = run("import rsa\n\n  rsa.generate(\n    2048)\n")
    loc = out[0].location
    assert (loc.path, loc.line, loc.column, loc.end_line) == ("app/x.py", 3, 3, 4)
    assert out[0].text == "rsa.generate(\n    2048)"


def test_empty_and_garbage() -> None:
    assert resolve_python(b"", "a.py") == []
    assert resolve_python(b"\x00\x01\x02", "a.py") == []


def test_deep_nesting_does_not_crash() -> None:
    n = 10_000
    assert resolve_python(b"x = " + b"(" * n + b"1" + b")" * n + b"\n", "a.py") == []
    assert isinstance(
        resolve_python(b"import m\nm.f(" * 1 + b"[" * n + b"]" * n + b")\n", "a.py"), list
    )
    nested = b"import m\nx = " + b"m.f(" * 2000 + b"1" + b")" * 2000 + b"\n"
    assert len(resolve_python(nested, "a.py")) == 2000
    chain = b"import m\nm" + b".f()" * 5000 + b"\n"
    assert isinstance(resolve_python(chain, "a.py"), list)


def test_performance_1000_lines() -> None:
    block = "import jwt\nfrom Crypto.PublicKey import RSA\n"
    block += "".join(
        f"def f{i}(a):\n    k = RSA.generate(2048)\n"
        f"    return jwt.encode(a, k, algorithm='RS256')\n"
        for i in range(330)
    )
    data = block.encode()
    resolve_python(data, "a.py")
    start = time.perf_counter()
    out = resolve_python(data, "a.py")
    assert len(out) == 660
    assert time.perf_counter() - start < 1.0


# ---------------------------------------------------------------- review fixes
def sites(src: str) -> list[tuple[str, int]]:
    return sorted((c.name, c.location.line) for c in run(src))


def test_complex_and_py2_literals_do_not_lose_the_file() -> None:
    out = run('import a\na.f(1j, "z")\na.g(0777, 1L)\na.h(1)\n')
    assert [c.name for c in out] == ["a.f", "a.g", "a.h"]
    assert out[0].args == (Unknown("1j"), "z")
    assert all(isinstance(x, Unknown) for x in out[1].args)


def test_variables_are_scoped_per_function() -> None:
    src = """
from cryptography.hazmat.primitives.asymmetric import rsa
def a():
    key = load()
    key.sign(1)
def b():
    key = rsa.generate_private_key(65537, 2048)
    key.sign(2)
"""
    signs = [c for c in run(src) if c.name.endswith(".sign")]
    assert [(c.name, c.args) for c in signs] == [(f"{RSA_GEN}().sign", (2,))]


def test_two_functions_bind_same_name_to_different_things() -> None:
    src = """
from cryptography.hazmat.primitives.asymmetric import rsa, ec
def a():
    key = rsa.generate_private_key(65537, 2048)
    key.sign(1)
def b():
    key = ec.generate_private_key(ec.SECP256R1())
    key.sign(2)
"""
    signs = {c.args: c.name for c in run(src) if c.name.endswith(".sign")}
    assert signs[(1,)].startswith("cryptography.hazmat.primitives.asymmetric.rsa.")
    assert signs[(2,)].startswith("cryptography.hazmat.primitives.asymmetric.ec.")


def test_function_falls_back_to_module_binding() -> None:
    src = "import a\nk = a.f()\ndef g():\n    k.sign()\n"
    assert "a.f().sign" in names(src)


def test_any_other_binding_in_scope_conflicts() -> None:
    assert "a.f().sign" not in names("import a\nk = a.f()\nk = load()\nk.sign()\n")
    assert "a.f().sign" not in names("import a\nk = a.f()\nfor k in z:\n    pass\nk.sign()\n")
    assert "a.f().sign" not in names("import a\nk = a.f()\nk, j = z\nk.sign()\n")
    assert "a.f().sign" not in names("import a\nk = a.f()\nif (k := z):\n    pass\nk.sign()\n")
    assert "a.f().sign" not in names("import a\nk = a.f()\nwith z() as k:\n    pass\nk.sign()\n")
    assert "a.f().sign" not in names(
        "import a\nk = a.f()\ntry:\n    pass\nexcept E as k:\n    pass\nk.sign()\n"
    )


def test_alternative_imports_emit_one_site_each() -> None:
    src = """
try:
    from Cryptodome.PublicKey import RSA
except ImportError:
    from Crypto.PublicKey import RSA
RSA.generate(2048)
"""
    assert names(src) == ["Cryptodome.PublicKey.RSA.generate", "Crypto.PublicKey.RSA.generate"]
    src = (
        "try:\n    import jwt\nexcept ImportError:\n    import jose.jwt as jwt\njwt.encode(p, k)\n"
    )
    assert names(src) == ["jwt.encode", "jose.jwt.encode"]
    src = """
def f():
    try:
        import jwt
    except ImportError:
        import jose.jwt as jwt
    jwt.encode(p, k)
"""
    assert names(src) == ["jwt.encode", "jose.jwt.encode"]


def test_alternative_import_variables_carry_all_names() -> None:
    src = """
try:
    from Cryptodome.PublicKey import RSA
except ImportError:
    from Crypto.PublicKey import RSA
k = RSA.generate(2048)
k.sign(b"x")
"""
    assert sorted(c.name for c in run(src) if c.name.endswith(".sign")) == [
        "Crypto.PublicKey.RSA.generate().sign",
        "Cryptodome.PublicKey.RSA.generate().sign",
    ]


def test_import_also_bound_by_def_or_assignment_is_unresolved() -> None:
    assert names("import rsa\nrsa = make()\nrsa.f()\n") == []
    assert names("import rsa\nclass rsa:\n    pass\nrsa.f()\n") == []


def test_bom_stripped() -> None:
    out = resolve_python(b"\xef\xbb\xbfimport rsa\nrsa.generate(1)\n", "a.py")
    assert out[0].location.line == 2
    out = resolve_python(b"\xef\xbb\xbfimport rsa; rsa.generate(1)\n", "a.py")
    assert out[0].location.column == 13


def test_shadowing_by_other_binding_kinds() -> None:
    base = "import rsa\n"
    assert names(base + "def f(xs):\n    for rsa in xs:\n        rsa.f()\n") == []
    assert (
        names(base + "def f():\n    try:\n        pass\n    except E as rsa:\n        rsa.f()\n")
        == []
    )
    assert names(base + "def f(xs):\n    return [rsa.f() for rsa in xs]\n") == []
    assert names(base + "def f():\n    with z() as rsa:\n        rsa.f()\n") == []
    assert names(base + "def f():\n    if (rsa := z()):\n        rsa.f()\n") == []
    assert names(base + "def f():\n    rsa, x = z()\n    rsa.f()\n") == []
    assert names(base + "def f():\n    import other as rsa\n    rsa.f()\n") == ["other.f"]
    # module scope unaffected by a comprehension variable elsewhere
    assert names(base + "[rsa for rsa in z]\nrsa.f()\n") == ["rsa.f"]


def test_shadowing_constants_and_star_names() -> None:
    src = 'import jwt\nALG = "RS256"\ndef f(ALG):\n    jwt.encode(a, k, algorithm=ALG)\n'
    assert run(src)[0].kwargs == {"algorithm": Unknown("ALG")}
    src = 'import jwt\nALG = "RS256"\nfor ALG in z:\n    pass\njwt.encode(a, k, algorithm=ALG)\n'
    assert run(src)[0].kwargs == {"algorithm": Unknown("ALG")}
    src = "from m import *\ndef f(generate):\n    generate(1)\ndef g():\n    generate(2)\n"
    assert sites(src) == [("m.generate", 5)]
    assert names("from m import *\ndef f():\n    for generate in z:\n        generate(1)\n") == []


def test_class_attribute_binding() -> None:
    src = """
from cryptography.hazmat.primitives.asymmetric import rsa
class S:
    k = rsa.generate_private_key(65537, 2048)
    def go(self):
        self.k.sign(1)
        S.k.sign(2)
"""
    out = [c.args for c in run(src) if c.name.endswith(".sign")]
    assert sorted(out) == [(1,), (2,)]


def test_crlf_walrus_match() -> None:
    src = "import rsa\r\nrsa.generate(1)\r\nx = 1\r\nrsa.f(2)\r\n"
    assert sites(src) == [("rsa.f", 4), ("rsa.generate", 2)]
    assert names("import a\nif (n := a.f(1)):\n    pass\n") == ["a.f"]
    src = "import a\nmatch v:\n    case [x, y]:\n        a.f(x)\n    case _:\n        a.g()\n"
    assert names(src) == ["a.f", "a.g"]


def test_callref_has_no_trailing_parens() -> None:
    src = "import x\nk = x.f()\nx.g(k, x.f(), x.f().h)\n"
    call = next(c for c in run(src) if c.name == "x.g")
    assert call.args == (CallRef("x.f"), CallRef("x.f"), CallRef("x.f().h"))


def test_constants_lists_dicts_aliases() -> None:
    src = """
import jwt
ALGS = ["RS256"]
A = "ES256"
B = A
OPTS = {"algorithm": "RS256"}
jwt.decode(t, k, algorithms=ALGS)
jwt.encode(p, k, algorithm=B)
jwt.encode(p, k, **OPTS)
jwt.encode(p, k, opts=OPTS)
"""
    out = run(src)
    assert out[0].kwargs == {"algorithms": ["RS256"]}
    assert out[1].kwargs == {"algorithm": "ES256"}
    assert out[2].kwargs == {}
    assert out[3].kwargs == {"opts": {"algorithm": "RS256"}}


def test_mutated_constants_not_constant() -> None:
    src = 'import jwt\nALGS = ["RS256"]\nALGS.append("HS256")\njwt.decode(t, k, algorithms=ALGS)\n'
    assert run(src)[0].kwargs == {"algorithms": Unknown("ALGS")}
    src = 'import jwt\nOPTS = {"a": "RS256"}\nOPTS["a"] = y\njwt.decode(t, k, opts=OPTS)\n'
    assert run(src)[0].kwargs == {"opts": Unknown("OPTS")}


def test_global_rebinding_defeats_constant() -> None:
    src = """
import jwt
ALG = "RS256"
def f():
    global ALG
    ALG = "HS256"
jwt.encode(p, k, algorithm=ALG)
"""
    assert run(src)[0].kwargs == {"algorithm": Unknown("ALG")}
    src = src.replace('    ALG = "HS256"', "    for ALG in z:\n        pass")
    assert run(src)[0].kwargs == {"algorithm": Unknown("ALG")}


def test_global_assigned_variable_resolves_in_other_function() -> None:
    src = """
from cryptography.hazmat.primitives.asymmetric import rsa
K = None
def init():
    global K
    K = rsa.generate_private_key(65537, 2048)
def use():
    K.sign(1)
"""
    assert f"{RSA_GEN}().sign" in names(src)


def test_match_captures_shadow() -> None:
    base = "import rsa, jwt\n"
    for pattern in ("[rsa, b]", '{"a": rsa}', "Foo(x=rsa)", "[1, 2] as rsa", "[*rsa]"):
        src = base + f"match v:\n    case {pattern}:\n        rsa.f()\n"
        assert names(src) == [], pattern
    src = base + "match v:\n    case Foo(x=1):\n        rsa.f()\n"
    assert names(src) == ["rsa.f"]


def test_mutated_alias_disqualifies_source() -> None:
    src = "import jwt\nL = [1]\nL2 = L\nL2.append(1)\njwt.decode(t, k, algorithms=L)\n"
    assert run(src)[0].kwargs == {"algorithms": Unknown("L")}


def test_constant_fan_out_is_bounded() -> None:
    lines = ["import jwt", "A0 = [1]"]
    lines += [f"A{i} = [{', '.join([f'A{i - 1}'] * 8)}]" for i in range(1, 10)]
    lines += ["jwt.decode(t, k, algorithms=A9)", "jwt.decode(t, k, algorithms=A2)"]
    start = time.perf_counter()
    out = run("\n".join(lines) + "\n")
    assert time.perf_counter() - start < 1.0
    assert out[0].kwargs == {"algorithms": Unknown("A9")}
    assert out[1].kwargs["algorithms"] == [[[1]] * 8] * 8  # 73 nodes: well inside budget


def test_huge_literal_argument_is_unknown() -> None:
    src = "import m\nm.f([" + ", ".join(["1"] * 5000) + "])\n"
    assert isinstance(run(src)[0].args[0], Unknown)
