# Acme Pay (demo)

A tiny, made-up payments app. It is **intentionally vulnerable demo code** for
quantum-scan. Do not deploy it. It contains no real keys or secrets.

It has two kinds of code:

- Code that uses RSA, which quantum-scan should flag.
- Look-alike code that is safe, which quantum-scan must leave alone.

Try it:

```bash
quantum-scan examples/vulnerable-app
```

`EXPECTED.md` lists every finding the scan should report, and every look-alike it
should not. The `# expected:` and `# not-a-finding` comments in the code are only
for people. The scanner does not read them.
