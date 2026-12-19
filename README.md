# shorline

Status: Phase 2 multi-language scanner. Supports Rust, Go, JavaScript, TypeScript, and Python, non-source cryptographic artifacts, external CBOM merge, cross-file Rust wrapper and agility analysis, a policy engine, CycloneDX 1.6 CBOM, SARIF 2.1.0, human report, labeled corpus validator, and Twigpine validation report.

shorline is a static scanner that inventories the cryptography in a Rust, Go, JavaScript, TypeScript, or Python codebase and classifies each use by what a quantum computer would do to it. It reads language manifests and lockfiles (`Cargo.lock`, `Cargo.toml`, `go.mod`, `package-lock.json`, `pnpm-lock.yaml`, `uv.lock`, `poetry.lock`, and `requirements.txt`) plus source. It also reads PEM and DER certificates and keys, OpenSSH public and private key headers, and TLS configuration files. It emits native JSON, a CycloneDX 1.6 CBOM, SARIF 2.1.0, and a human report. It never builds, executes, or contacts the target.

## Install

Requires Python 3.11 or newer and Semgrep on `PATH`.

```console
$ python -m pip install -e '.[test]'
$ python -m pip install semgrep
```

## 60-second quickstart

Scan a source tree without building or running it:

```console
$ shorline scan /path/to/project --json result.json --cbom cbom.json --sarif results.sarif
```

External CycloneDX 1.6 CBOMs can be merged into the same result. The flag is repeatable:

```console
$ shorline scan /path/to/project --merge-cbom theia.cbom.json --merge-cbom sonar.cbom.json --json merged.json
```

Non-source artifact scanning is static and redacting: private key bodies are never copied into native JSON, human output, CBOM, or SARIF. Findings report only path, line, key type or algorithm, and key size when it can be parsed. Artifact evidence is tagged `D5`; imported external evidence is tagged `CBOM`.

Rust analysis also includes a bounded cross-file pass over parsed source structure. It propagates cryptographic classifications through local helper wrappers, `use` imports, and `pub use` aliases, distinguishes artifact-bound freshness enforcement before signature verification as Q7, and reports cross-file missing or unenforced algorithm tags (A4) plus unversioned signing bytes (A8). The pass is static, deterministic, depth-bounded, and does not invoke Rust tooling. Receiver types are inferred only for parameters, explicitly typed locals, direct `Type::new` or `Type::default` construction, and `self`. It does not model constructor return types, struct literals, clones, trait objects, items or calls inside macro invocation bodies, dynamic trait dispatch, or indirect calls through closures and function pointers.

The human report goes to standard output unless native JSON is written there. Exit codes are `0` for no unsuppressed gating finding, `1` for at least one gating finding, and `2` for an operational or input error.

Validate the scanner against the labeled corpus:

```console
$ shorline corpus-validate corpus/
```

## CI gating example

```yaml
- run: python -m pip install -e . semgrep
- run: shorline scan . --policy shorline.toml --sarif shorline.sarif
```

A repository can place `shorline.toml` at its root or pass `--policy`. Accepted findings go in a separate baseline file passed with `--baseline baseline.toml`, and each entry requires a reason and expiry date:

```toml
[[entries]]
id = "shl-0123456789abcdef"
reason = "Migration tracked in issue 42"
expires = "2027-06-01"
```

A path the analysis cannot handle, such as a file Semgrep cannot parse or vendored code, can be excluded in `shorline.toml` with the same reason and expiry rule. Every report prints the active excludes:

```toml
[[exclude]]
paths = ["crates/foo/src/generated/**"]
reason = "Semgrep cannot parse cfg attributes on struct pattern fields"
expires = "2027-06-30"
```

## Why

Most "quantum-vulnerable crypto" lists stop at the algorithm name: RSA, ECDSA, X25519 are Shor-broken, SHA-256 and AES-256 are fine. That is true and it is not enough to decide what to fix first. Two Shor-broken uses can have very different urgency:

- Harvest-now-decrypt-later (HNDL). Ciphertext someone can record today and open later. Key exchange and key wrapping. Fix first when the data has a long life.
- Forgery-later. A signature or identity that must still be trustworthy years from now. An adversary with a quantum computer forges it after the fact, so nothing needs recording today.
- Grover-only. Hashes, MACs and symmetric ciphers at 256 bits. Keep them.

A separate set of findings has nothing to do with quantum math: code that cannot switch algorithms without a rewrite. Fixed signature lengths, a hardcoded `alg`, an identifier length cap that would reject any post-quantum key, a TLS provider pinned to one that has no hybrid key exchange. The spec calls these agility findings.

The worked example is a manual review of Twigpine/node at commit `cc9ad3f`, which sorted each use of cryptography it found into these buckets by hand. shorline is that review turned into a tool. See `docs/SPEC.md`, appendix A.

## Prior art in one paragraph

IBM's sonar-cryptography and CBOMkit cover Java, Python and Go, with C# in development, and have no Rust support today. Two Rust proposals are open there as of 2026-12-04. The existing tools inventory what is used. They do not rank by HNDL against forgery-later, and they do not check agility. Details and links are in `docs/IDEA.md`.

## Non-goals

- No dynamic analysis, no running the target, no network access during a scan.
- No container image scanning or general binary analysis. cbomkit-theia already covers those. shorline does parse cryptographic certificate and key file formats directly.
- No exploit or attack tooling. The tool reports where crypto is used and how it is shaped.
- No claim about what a peer or an edge negotiates at runtime. A static scan cannot see that, and the report says so.
- No replacement for `cargo audit`. That tool matches known advisories. This one maps crypto use against a migration timeline.
- Not a migration tool. It names the problem and the class, not the patch.

## Output shape (illustrative)

Everything below is hand-written to show the output shape. The locations are borrowed from the Twigpine review, not from a scan.

```console
$ shorline scan ./some-rust-project
shorline (example output, not real)

HNDL exposure
  [Q2] high    X25519 key wrap, ciphertext stored durably
    src/encrypt.rs:133-146   (crypto_box ChaChaBox)
    confidence: high   evidence: source + Cargo.lock
  [Q3] medium  outbound TLS has no hybrid key exchange
    Cargo.toml:54   reqwest feature "rustls-tls" selects the ring provider
    confidence: medium   evidence: Cargo.toml + Cargo.lock

Forgery-later exposure
  [Q5] high    identity is the raw Ed25519 public key
    src/did.rs:21

Agility
  [A3] identifier length cap rejects post-quantum key sizes
    src/did.rs:110
  [A2] signature length fixed at 64 bytes
    src/p2p.rs:509

Mitigated
  [Q4] hybrid key exchange preferred (aws-lc-rs, prefer-post-quantum)

Summary: 2 high, 1 medium, 2 agility, 1 mitigated   exit code 1
```

## Layout

```
README.md
data/             algorithm registry (SHL-3) and ecosystem-scoped package catalog (SHL-8)
rules/rust/       offline Semgrep rules for Rust
rules/go/         offline Semgrep rules for Go
rules/js/         offline Semgrep rules for JavaScript and TypeScript
rules/python/     offline Semgrep rules for Python
src/shorline/     scanner, artifact and lockfile parsers, CBOM importer, policy engine, corpus validator, and emitters
corpus/           labeled synthetic fixtures across the supported languages and artifact formats
tests/            unit, schema, packaging, and static-only tests
docs/IDEA.md      problem, prior art, and language scope
docs/SPEC.md      draft v0, clause IDs SHL-1 through SHL-19
docs/PLAN.md      phases, success criteria, risks
docs/VALIDATION.md  read-only validation against twigpine/node
```

## License

Dual licensed under Apache-2.0 (`LICENSE-APACHE`) or MIT (`LICENSE-MIT`), at your option.
