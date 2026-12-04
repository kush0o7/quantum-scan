"""Tests for the JavaScript/TypeScript resolver (T1.4)."""
# ruff: noqa: E501

from __future__ import annotations

import time

import pytest

from quantum_scan.engine.callsite import CallRef, CallSite, Unknown
from quantum_scan.engine.javascript import dialect_for, resolve_javascript


def run(src: str, dialect: str = "js") -> list[CallSite]:
    return resolve_javascript(src.encode(), "app/x.js", dialect=dialect)  # type: ignore[arg-type]


def names(src: str, dialect: str = "js") -> list[str]:
    return [c.name for c in run(src, dialect)]


def test_dialect_for() -> None:
    assert dialect_for("a/b.js") == "js"
    assert dialect_for("a.MJS") == "js"
    assert dialect_for("a.cjs") == "js"
    assert dialect_for("a.jsx") == "js"
    assert dialect_for("a.ts") == "ts"
    assert dialect_for("a.mts") == "ts"
    assert dialect_for("a.cts") == "ts"
    assert dialect_for("a.tsx") == "tsx"
    assert dialect_for("a.py") is None


# ---- ESM imports


def test_default_import() -> None:
    assert names("import jwt from 'jsonwebtoken'; jwt.sign(p, k);") == ["jsonwebtoken.sign"]


def test_namespace_import_and_node_prefix() -> None:
    assert names("import * as c from 'node:crypto'; c.createHash('sha256');") == [
        "crypto.createHash"
    ]


def test_named_and_aliased_import() -> None:
    src = "import { generateKeyPairSync, createSign as cs } from 'crypto';\n"
    src += "generateKeyPairSync('rsa'); cs('SHA256');"
    assert names(src) == ["crypto.generateKeyPairSync", "crypto.createSign"]


def test_default_plus_named_import() -> None:
    assert names("import x, { a } from 'm'; x.f(); a();") == ["m.f", "m.a"]


def test_scoped_and_subpath_specifiers() -> None:
    src = "import { SignJWT } from 'jose/jwt/sign'; import w from '@peculiar/webcrypto';\n"
    src += "new SignJWT({}); w.x();"
    assert names(src) == ["jose/jwt/sign.SignJWT", "@peculiar/webcrypto.x"]


def test_type_only_imports_ignored() -> None:
    src = "import type { X } from 'crypto'; import { type Y, z } from 'crypto';\n"
    src += "X(); Y(); z();"
    assert names(src, "ts") == ["crypto.z"]


def test_import_type_default_ignored() -> None:
    assert names("import type c from 'crypto'; c.f();", "ts") == []


def test_ts_import_equals_require() -> None:
    assert names("import c = require('node:crypto'); c.createSign('x');", "ts") == [
        "crypto.createSign"
    ]


def test_reexport_creates_no_call_sites() -> None:
    assert names("export { sign } from 'jsonwebtoken'; export * from 'crypto';") == []


# ---- CJS


@pytest.mark.parametrize("kw", ["const", "let", "var"])
def test_require_default(kw: str) -> None:
    assert names(f"{kw} c = require('node:crypto'); c.createSign('a');") == ["crypto.createSign"]


def test_require_destructuring() -> None:
    src = "const { generateKeyPairSync: g, createSign } = require('node:crypto'); g('rsa'); createSign('x');"
    assert names(src) == ["crypto.generateKeyPairSync", "crypto.createSign"]


def test_require_member() -> None:
    assert names("const g = require('crypto').generateKeyPairSync; g('rsa');") == [
        "crypto.generateKeyPairSync"
    ]


def test_require_direct_call() -> None:
    assert names("require('crypto').generateKeyPairSync('rsa');") == ["crypto.generateKeyPairSync"]


def test_create_require() -> None:
    src = (
        "import { createRequire } from 'module'; const require = createRequire(import.meta.url);\n"
    )
    src += "const c = require('crypto'); c.createSign('x');"
    assert names(src) == ["module.createRequire", "crypto.createSign"]


# ---- dynamic import


def test_dynamic_import_await() -> None:
    src = "async function f(){ const c = await import('node:crypto'); c.createSign('x');"
    src += " const { createECDH } = await import('crypto'); createECDH('p'); }"
    assert names(src) == ["crypto.createSign", "crypto.createECDH"]


def test_dynamic_import_then_skipped() -> None:
    assert names("import('crypto').then((c) => c.createSign('x'));") == []


# ---- member chains


def test_member_chain_and_optional_and_subscript() -> None:
    src = "import x from 'm'; x.a.b(1); x?.a(2); x['a'](3); x?.['k'].z(4); x[v](5);"
    assert names(src) == ["m.a.b", "m.a", "m.a", "m.k.z"]


def test_new_expressions() -> None:
    src = "import X, * as y from 'm'; new X(1); new y.Y(2);"
    assert names(src) == ["m", "m.Y"]


# ---- variables from calls


def test_variable_from_call() -> None:
    src = "import crypto from 'crypto'; const ecdh = crypto.createECDH('prime256v1'); ecdh.generateKeys();"
    assert names(src) == ["crypto.createECDH", "crypto.createECDH().generateKeys"]


def test_sign_update_chain() -> None:
    src = "const crypto = require('crypto'); const s = crypto.createSign('SHA256'); s.update(d); s.sign(k);"
    assert names(src)[1:] == ["crypto.createSign().update", "crypto.createSign().sign"]


def test_await_wrapped_call() -> None:
    src = "import * as jose from 'jose'; async function f(){ const k = await jose.generateKeyPair('RS256'); k.publicKey.x(); }"
    assert names(src) == ["jose.generateKeyPair", "jose.generateKeyPair().publicKey.x"]


def test_conflicting_assignments_unresolved() -> None:
    src = "import c from 'crypto'; let s = c.createSign('a'); s = c.createVerify('b'); s.sign();"
    assert names(src) == ["crypto.createSign", "crypto.createVerify"]


def test_let_then_assign() -> None:
    src = "import c from 'crypto'; let s; s = c.createSign('a'); s.sign();"
    assert names(src) == ["crypto.createSign", "crypto.createSign().sign"]


def test_destructure_from_call_result() -> None:
    src = "import forge from 'node-forge';\n"
    src += "const { publicKey, privateKey } = forge.pki.rsa.generateKeyPair({ bits: 2048 });\n"
    src += "publicKey.encrypt(x); privateKey.decrypt(y);"
    assert names(src)[1:] == [
        "node-forge.pki.rsa.generateKeyPair().publicKey.encrypt",
        "node-forge.pki.rsa.generateKeyPair().privateKey.decrypt",
    ]


def test_destructure_awaited_call_result() -> None:
    src = "import * as jose from 'jose'; async function f(){ const { privateKey } = await jose.generateKeyPair('RS256'); privateKey.x(); }"
    assert names(src)[-1] == "jose.generateKeyPair().privateKey.x"


# ---- constants and arguments


def test_literal_args() -> None:
    (site,) = run("import c from 'c'; c.f('a', `b`, 1, -2, 1.5, true, false, null, undefined);")
    assert site.args == ("a", "b", 1, -2, 1.5, True, False, None, None)


def test_template_with_substitution_is_unknown() -> None:
    (site,) = run("import c from 'c'; c.f(`a${x}`);")
    assert isinstance(site.args[0], Unknown)


def test_escape_sequences() -> None:
    (site,) = run(r"import c from 'c'; c.f('a\nb\x41B');")
    assert site.args == ("a\nbAB",)


def test_arrays_objects_and_spread() -> None:
    src = "import c from 'c'; c.f([1, 'a', ...r], { a: 1, 'b-c': 'x', [k]: 2, ...o, m() {}, 3: 4 }, ...rest);"
    (site,) = run(src)
    assert site.args[0] == [1, "a", Unknown("...r")]
    assert site.args[1] == {"a": 1, "b-c": "x", "3": 4}
    assert isinstance(site.args[2], Unknown)


def test_module_const_substitution_including_shorthand() -> None:
    src = "import jwt from 'jsonwebtoken'; const ALG = 'RS256'; const BITS = 2048; let v = 1;\n"
    src += "jwt.sign(p, k, { algorithm: ALG, bits: BITS, v }); jwt.sign(p, k, { algorithm });"
    first, second = run(src)
    assert first.args[2] == {"algorithm": "RS256", "bits": 2048, "v": Unknown("v")}
    assert isinstance(second.args[2], dict) and second.args[2]["algorithm"] == Unknown("algorithm")
    assert run("import c from 'c'; const A = 'x'; c.f(A);")[0].args == ("x",)


def test_nested_calls_and_members_are_callrefs() -> None:
    src = "import c from 'crypto'; c.f(c.constants.RSA_PKCS1_PADDING, c.curve('a'), local());"
    site = run(src)[0]
    assert site.name == "crypto.f"
    assert site.args[0] == CallRef("crypto.constants.RSA_PKCS1_PADDING")
    assert site.args[1] == CallRef("crypto.curve")
    assert isinstance(site.args[2], Unknown)


def test_ts_wrappers_in_args() -> None:
    (site,) = run("import c from 'c'; c.f('rsa' as const, (2048 as number));")  # js: broken ok
    assert site.name == "c.f"
    (ts,) = run("import c from 'c'; c.f('rsa' as const, (2048 as number), <any>'x');", "ts")
    assert ts.args == ("rsa", 2048, "x")


# ---- shadowing and look-alikes


def test_param_shadows_import() -> None:
    src = "import c from 'crypto'; function f(c) { c.createSign('x'); } c.createSign('y');"
    assert [(s.name, s.location.line) for s in run(src)] == [("crypto.createSign", 1)]
    assert (
        names("import c from 'crypto'; const f = (c) => c.sign(); const g = ({ c }) => c.sign();")
        == []
    )


def test_local_declaration_shadows_import() -> None:
    src = "import c from 'crypto'; function f() { const c = { sign() {} }; c.sign(); }"
    assert names(src) == []


def test_local_object_lookalike_not_resolved() -> None:
    src = "const myCrypto = { generateKeyPairSync() {} }; myCrypto.generateKeyPairSync('rsa');"
    assert names(src) == []
    assert names("function generateKeyPairSync() {} generateKeyPairSync('rsa'); other.f();") == []


def test_neutral_call_still_resolves() -> None:
    assert names("const crypto = require('crypto'); crypto.createHash('sha256');") == [
        "crypto.createHash"
    ]


# ---- TypeScript


def test_ts_casts_and_non_null() -> None:
    src = "import * as crypto from 'crypto'; (crypto as any).generateKeyPairSync('rsa'); "
    src += "crypto.generateKeyPairSync!('rsa'); (<any>crypto).g('x');"
    assert names(src, "ts") == ["crypto.generateKeyPairSync"] * 2 + ["crypto.g"]


def test_ts_types_and_generics() -> None:
    src = "import jwt from 'jsonwebtoken';\n"
    src += "interface O { a: string }\n"
    src += "function sign<T extends O>(p: T, k?: string): string { return jwt.sign<T>(p, k!, { algorithm: 'RS256' }); }\n"
    (site,) = run(src, "ts")
    assert site.name == "jsonwebtoken.sign"
    assert site.args[2] == {"algorithm": "RS256"}


def test_ts_param_shadow() -> None:
    src = "import c from 'crypto'; function f(this: X, c: any, d?: number) { c.sign(); } "
    assert names(src, "ts") == []


def test_tsx_with_jsx() -> None:
    src = (
        "import c from 'crypto';\nexport const A = () => <div>{c.createSign('x').sign(k)}</div>;\n"
    )
    assert names(src, "tsx") == ["crypto.createSign().sign", "crypto.createSign"]


def test_jsx_in_js_dialect() -> None:
    src = "import c from 'crypto';\nconst A = () => <p>c.createSign('x') {c.createHash('a')}</p>;\n"
    assert names(src) == ["crypto.createHash"]


# ---- realistic snippets


def test_keygen_sync_rsa() -> None:
    src = "const { generateKeyPairSync } = require('node:crypto');\n"
    src += "const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });\n"
    (site, *_) = run(src)
    assert site.name == "crypto.generateKeyPairSync"
    assert site.args == ("rsa", {"modulusLength": 2048})


def test_keygen_async_ec_callback() -> None:
    src = "import { generateKeyPair } from 'crypto';\n"
    src += "generateKeyPair('ec', { namedCurve: 'P-256' }, (err, pub, priv) => { save(pub); });\n"
    (site,) = run(src)
    assert site.args[:2] == ("ec", {"namedCurve": "P-256"})
    assert len(site.args) == 3 and isinstance(site.args[2], Unknown)


def test_public_encrypt_and_dh() -> None:
    src = "const c = require('crypto'); c.publicEncrypt({ key, padding: c.constants.RSA_PKCS1_PADDING }, buf);\n"
    src += "const dh = c.createDiffieHellman(2048); dh.generateKeys();"
    assert names(src) == [
        "crypto.publicEncrypt",
        "crypto.createDiffieHellman",
        "crypto.createDiffieHellman().generateKeys",
    ]


def test_create_verify() -> None:
    src = "const c = require('crypto'); const v = c.createVerify('SHA256'); v.update(d); v.verify(pub, sig);"
    assert names(src)[-1] == "crypto.createVerify().verify"


def test_jsonwebtoken_sign() -> None:
    src = "const jwt = require('jsonwebtoken'); jwt.sign(payload, key, { algorithm: 'RS256' });"
    (site,) = run(src)
    assert site.args[2] == {"algorithm": "RS256"}


def test_jose_fluent_chain() -> None:
    src = "import * as jose from 'jose';\n"
    src += "await new jose.SignJWT({ a: 1 }).setProtectedHeader({ alg: 'ES256' }).sign(key);\n"
    by_name = {s.name: s for s in run(src)}
    assert set(by_name) == {
        "jose.SignJWT",
        "jose.SignJWT().setProtectedHeader",
        "jose.SignJWT().setProtectedHeader().sign",
    }
    assert by_name["jose.SignJWT().setProtectedHeader"].args == ({"alg": "ES256"},)


def test_jose_chain_names_exact() -> None:
    src = "import { SignJWT } from 'jose'; new SignJWT(p).setProtectedHeader({ alg: 'ES256' });"
    assert sorted(names(src)) == ["jose.SignJWT", "jose.SignJWT().setProtectedHeader"]


def test_node_forge() -> None:
    src = "const forge = require('node-forge'); forge.pki.rsa.generateKeyPair({ bits: 2048 });"
    (site,) = run(src)
    assert site.name == "node-forge.pki.rsa.generateKeyPair"
    assert site.args == ({"bits": 2048},)


def test_minified_bundle() -> None:
    src = 'var a=require("crypto");a.generateKeyPairSync("rsa",{modulusLength:2048})'
    (site,) = run(src)
    assert site.name == "crypto.generateKeyPairSync"
    assert site.args == ("rsa", {"modulusLength": 2048})


# ---- strings / comments never produce sites


def test_strings_and_comments_are_not_calls() -> None:
    src = "import c from 'crypto';\n// c.createSign('x')\n/* c.createSign('y') */\n"
    src += "const s = \"c.createSign('z')\"; const t = `c.createSign('w')`; const r = /c.createSign()/;\n"
    assert names(src) == []


def test_template_substitution_call_is_real() -> None:
    assert names("import c from 'crypto'; const s = `${c.createSign('x')}`;") == [
        "crypto.createSign"
    ]


# ---- E1 / E3 / E4 (research-brief additions)


def test_global_webcrypto_subtle() -> None:
    src = "crypto.subtle.generateKey({ name: 'RSA-OAEP' }, true, ['encrypt']);\n"
    src += "globalThis.crypto.subtle.sign('a', k, d); window.crypto.subtle.verify(1);\n"
    src += "self.crypto.subtle.importKey('raw', k);"
    assert names(src) == [
        "crypto.subtle.generateKey",
        "crypto.subtle.sign",
        "crypto.subtle.verify",
        "crypto.subtle.importKey",
    ]


def test_global_webcrypto_only_subtle() -> None:
    assert names("crypto.getRandomValues(a); crypto.randomUUID(); window.foo.subtle.x();") == []


@pytest.mark.parametrize(
    "decl",
    [
        "const crypto = { subtle: { sign() {} } };",
        "import crypto from 'crypto';",
        "function f(crypto) { crypto.subtle.sign(); }",
    ],
)
def test_global_webcrypto_disabled_by_local_binding(decl: str) -> None:
    src = decl + " globalThis.crypto.subtle.sign(); crypto.subtle.sign();"
    got = names(src)
    assert "crypto.subtle.sign" not in got or decl.startswith("import")
    if not decl.startswith("import"):
        assert got == []


def test_js_extension_stripped_from_subpath_only() -> None:
    src = "import { ed25519 } from '@noble/curves/ed25519.js'; import BN from 'bn.js';\n"
    src += "import { x } from 'jose/jwt/sign.mjs'; ed25519.sign(m, k); new BN(1); x();"
    assert names(src) == ["@noble/curves/ed25519.ed25519.sign", "bn.js", "jose/jwt/sign.x"]


# ---- locations, text, robustness


def test_location_and_text() -> None:
    src = "import c from 'crypto';\n\n  c.createSign('x');\n"
    (site,) = run(src)
    assert site.text == "c.createSign('x')"
    loc = site.location
    assert (loc.path, loc.line, loc.column, loc.end_line, loc.end_column) == (
        "app/x.js",
        3,
        3,
        3,
        20,
    )


def test_location_counts_characters_not_bytes() -> None:
    src = "import c from 'crypto';\nconst s = 'héllo🙂'; c.createSign('x');\n"
    (site,) = run(src)
    assert site.location.column == src.splitlines()[1].index("c.createSign") + 1


def test_bom_and_shebang() -> None:
    src = b"\xef\xbb\xbf#!/usr/bin/env node\nimport c from 'crypto'; c.createSign('x');"
    assert [s.name for s in resolve_javascript(src, "a.js", dialect="js")] == ["crypto.createSign"]


@pytest.mark.parametrize("dialect", ["js", "ts", "tsx"])
def test_robustness(dialect: str) -> None:
    d = dialect  # type: ignore[assignment]
    assert resolve_javascript(b"", "a.js", dialect=d) == []
    assert resolve_javascript(b"   \n", "a.js", dialect=d) == []
    resolve_javascript(b"import c from 'crypto'; c.createSign(((( {{{ [", "a.js", dialect=d)
    resolve_javascript(
        b"\xff\xfe\x00 import \xc3\x28 c from 'crypto'; c.f('\xff')", "a.js", dialect=d
    )
    resolve_javascript(bytes(range(256)) * 20, "a.js", dialect=d)
    deep = b"import c from 'c'; c.f(" + b"[" * 10000 + b"]" * 10000 + b");"
    resolve_javascript(deep, "a.js", dialect=d)
    deep_paren = b"import c from 'c'; c.f(" + b"(" * 10000 + b"1" + b")" * 10000 + b");"
    resolve_javascript(deep_paren, "a.js", dialect=d)
    deep_obj = b"import c from 'c'; c.f(" + b"{a:" * 10000 + b"1" + b"}" * 10000 + b");"
    resolve_javascript(deep_obj, "a.js", dialect=d)


def test_invalid_utf8_still_resolves() -> None:
    src = b"import c from 'crypto'; var x = '\xff\xfe'; c.createSign('x');"
    assert [s.name for s in resolve_javascript(src, "a.js", dialect="js")] == ["crypto.createSign"]


def test_deep_chain_is_bounded() -> None:
    src = "import c from 'c'; c" + ".a()" * 5000 + ";"
    start = time.perf_counter()
    run(src)
    assert time.perf_counter() - start < 2.0


def test_performance_1000_lines() -> None:
    block = (
        "const k{i} = c.createSign('SHA256'); k{i}.update(d); "
        "const r{i} = c.generateKeyPairSync('rsa', {{ modulusLength: 2048 }});\n"
    )
    src = "import c from 'crypto';\n" + "".join(block.format(i=i) for i in range(1000))
    run(src)  # warm up (parser creation)
    start = time.perf_counter()
    sites = run(src)
    elapsed = time.perf_counter() - start
    assert len(sites) == 3000
    assert elapsed < 0.5  # 3000 call sites: ~65 ms measured on a dev laptop; bound is CI-safe


# ---- review round: CallRef naming, .default interop, compiled output, const objects


def test_callref_has_no_trailing_parens() -> None:
    src = "import x from 'x'; import y from 'y'; const pad = x.f(); y.g(pad);"
    assert run(src)[1].args == (CallRef("x.f"),)


def test_callref_of_member_on_call_result() -> None:
    src = "import x from 'x'; import y from 'y'; const p = x.f(); y.g(p.h); const q = x.f().h; y.g(q);"
    gs = [s for s in run(src) if s.name == "y.g"]
    assert gs[0].args == (CallRef("x.f().h"),)
    assert gs[1].args == (CallRef("x.f().h"),)


def test_default_interop_dynamic_import() -> None:
    src = "async function f(){ (await import('jsonwebtoken')).default.sign(1);\n"
    src += "const { default: d } = await import('jsonwebtoken'); d.sign(2); }"
    assert names(src) == ["jsonwebtoken.sign", "jsonwebtoken.sign"]


def test_default_interop_namespace_and_require() -> None:
    src = "import * as m from 'm'; m.default.sign(1); require('m').default.sign(2);"
    src += "const r = require('m'); r.default.sign(3); r.sign(4);"
    assert names(src) == ["m.sign"] * 4


def test_default_not_dropped_on_non_module_base() -> None:
    assert names("import { a } from 'm'; a.default.x();") == ["m.a.default.x"]


def test_compiled_commonjs_default_import() -> None:
    src = (
        '"use strict";\n'
        "var __importDefault = (this && this.__importDefault) || function (mod) { return mod; };\n"
        'Object.defineProperty(exports, "__esModule", { value: true });\n'
        'const jsonwebtoken_1 = __importDefault(require("jsonwebtoken"));\n'
        "jsonwebtoken_1.default.sign(p, k, { algorithm: 'RS256' });\n"
    )
    (site,) = run(src)
    assert site.name == "jsonwebtoken.sign"
    assert site.args[2] == {"algorithm": "RS256"}


def test_compiled_import_star_and_helpers() -> None:
    src = "const c = __importStar(require('node:crypto')); c.createSign('x');\n"
    src += "const d = tslib.__importStar(require('crypto')); d.createVerify('x');\n"
    src += "const e = __toESM(require('crypto'), 1); e.default.createHash('a');\n"
    src += "const f = _interopRequireDefault(require('jsonwebtoken')); f.default.sign(1);"
    assert names(src) == [
        "crypto.createSign",
        "crypto.createVerify",
        "crypto.createHash",
        "jsonwebtoken.sign",
    ]


def test_sequence_callee_from_compiled_esm() -> None:
    src = "const crypto_1 = require('crypto'); (0, crypto_1.generateKeyPairSync)('rsa', { modulusLength: 2048 });"
    (site,) = run(src)
    assert site.name == "crypto.generateKeyPairSync"
    assert site.args == ("rsa", {"modulusLength": 2048})


def test_const_object_and_array_substitution() -> None:
    src = "import jwt from 'jsonwebtoken'; const OPTS = { algorithm: 'RS256' } as const; const ALGS = ['RS256'] satisfies string[];\n"
    src += "jwt.sign(p, k, OPTS); jwt.verify(t, k, { algorithms: ALGS });"
    sign, verify = run(src, "ts")
    assert sign.args[2] == {"algorithm": "RS256"}
    assert verify.args[2] == {"algorithms": ["RS256"]}


def test_const_alias_chain_and_nested() -> None:
    src = "import jwt from 'jsonwebtoken'; const A = 'RS256'; const B = A; const O = { o: { alg: B }, l: [A, 2] };\n"
    src += "jwt.sign(p, k, O); jwt.sign(p, k, B);"
    first, second = run(src)
    assert first.args[2] == {"o": {"alg": "RS256"}, "l": ["RS256", 2]}
    assert second.args[2] == "RS256"


def test_const_object_mutated_is_not_constant() -> None:
    src = (
        "import jwt from 'jsonwebtoken'; const OPTS = { algorithm: 'RS256' }; OPTS.algorithm = x;\n"
    )
    src += "jwt.sign(p, k, OPTS);"
    (site,) = run(src)
    assert site.args[2] == Unknown("OPTS")


def test_const_with_unknown_member_is_not_constant() -> None:
    src = "import jwt from 'jsonwebtoken'; const O = { algorithm: process.env.ALG }; jwt.sign(p, k, O);"
    assert run(src)[0].args[2] == Unknown("O")


def test_const_substitution_returns_independent_copies() -> None:
    src = "import c from 'c'; const L = [1]; c.f(L); c.f(L);"
    a, b = run(src)
    assert a.args[0] == b.args[0] == [1]
    assert a.args[0] is not b.args[0]


def test_relative_and_absolute_specifiers_skipped() -> None:
    src = "import a from './crypto'; import b from '../x'; const c = require('/abs/y'); const d = require('./z');\n"
    src += "a.f(); b.f(); c.f(); d.f(); require('./q').g();"
    assert names(src) == []


def test_create_require_alias() -> None:
    src = (
        "import { createRequire } from 'node:module'; const req = createRequire(import.meta.url);\n"
    )
    src += "const c = req('crypto'); c.createSign('x'); req('crypto').createVerify('y');"
    assert names(src)[1:] == ["crypto.createSign", "crypto.createVerify"]


def test_long_chain_resolves_once_and_is_fast() -> None:
    src = "import c from 'c'; c" + ".a()" * 5000 + ";"
    start = time.perf_counter()
    sites = run(src)
    assert time.perf_counter() - start < 1.0
    assert sites[-1].name == "c.a"  # innermost link resolves; overlong chains are dropped
    assert len(sites) < 5000


# ---- review round 2: argument budget and const disqualifiers


def test_const_fan_out_is_bounded() -> None:
    lines = ["import c from 'c'; const A0 = [1, 2];"]
    for i in range(1, 10):
        lines.append(f"const A{i} = [{', '.join([f'A{i - 1}'] * 8)}];")
    lines.append("c.f(A9); c.g(A2);")
    start = time.perf_counter()
    f, g = run("\n".join(lines))
    assert time.perf_counter() - start < 1.0
    assert isinstance(f.args[0], Unknown)
    assert isinstance(g.args[0], list) and len(g.args[0]) == 8  # small expansions still work


def test_big_literal_argument_is_unknown() -> None:
    src = "import c from 'c'; c.f([" + ", ".join(["1"] * 1500) + "]); c.f([1, 2, 3]);"
    big, small = run(src)
    assert isinstance(big.args[0], Unknown)
    assert small.args[0] == [1, 2, 3]


@pytest.mark.parametrize(
    "mutation",
    [
        "Object.assign(O, extra);",
        "O.list.push(1);",
        "O.items.sort();",
        "delete O.algorithm;",
        "O.n++;",
        "const P = O; P.algorithm = 'x';",
    ],
)
def test_const_disqualifiers(mutation: str) -> None:
    src = f"import c from 'c'; const O = {{ algorithm: 'RS256', list: [], items: [] }}; {mutation} c.f(O);"
    (site, *_) = [s for s in run(src) if s.name == "c.f"]
    assert site.args[0] == Unknown("O")


def test_const_array_mutating_method_disqualifies() -> None:
    src = "import c from 'c'; const L = ['RS256']; L.push('HS256'); c.f(L);"
    assert next(s for s in run(src) if s.name == "c.f").args[0] == Unknown("L")


def test_mutated_const_alias_is_not_constant() -> None:
    src = "import c from 'c'; const O = { a: 1 }; const P = O; P.a = 2; c.f(P);"
    assert run(src)[0].args[0] == Unknown("P")


def test_const_passed_to_function_stays_constant() -> None:
    src = "import c from 'c'; const O = { a: 1 }; someFn(O); c.f(O);"
    assert run(src)[0].args[0] == {"a": 1}
