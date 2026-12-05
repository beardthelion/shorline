# Plan

Status: draft v0, 2026-12-04. Effort figures are guesses from one author's pace on similar tools, not measurements.

## Principles

- Mirror the sibling tools (`ssrf-guard-audit`, `path-guard-audit`): a written taxonomy, Semgrep rules, a labeled corpus, a small CLI, a `corpus-validate` command, and a rule only ships if it fires on the vulnerable instance and stays quiet on the fixed one.
- Static only (SPEC SHL-17). Every phase keeps the no-network and no-execution tests green.
- No catalog entry or rule from memory. Each crate capability is checked against the crate's documentation and release notes at the version in the fixture.
- The tool says what the configuration allows, never what a peer negotiates.

## Phase 0: spec review (complete)

Deliverables: README, IDEA, SPEC, PLAN. Exit criteria met: OQ-1 (Python + Semgrep for MVP, revisit Rust core before Phase 2), OQ-5 (direct `Cargo.toml` features + optional user-supplied `--cargo-metadata PATH`), and OQ-3 (keep SHL-5.3 defaults, revisit after a second real-world repo) are settled in `SPEC.md` (SHL-19). Ready to begin Phase 1.

## Phase 1: MVP, Rust only

Order matters. Each step has an exit check.

1. **Skeleton and result schema.** CLI with `scan`, `corpus-validate`, `--json`, `--version`. Native result format (SHL-11). Exit codes (SHL-15.1). Exit check: an empty scan returns the schema with zero findings and exit 0, a missing Semgrep returns exit 2.
2. **Registry and catalog v0.** TOML registry (SHL-3) and a catalog (SHL-8) for the initial crate list, each entry verified against crate docs at a named version. Exit check: loading fails closed on an entry with an unknown `quantum` value or a missing `refs`.
3. **Cargo.lock classifier (D1).** Parse lockfiles, build the dependency graph, match the catalog, emit Q10 dependency findings. Exit check: fixtures for lockfile format variants, a workspace with two lockfiles, a lockfile with a git source and a path source, and an empty lockfile.
4. **Manifest and provider rules (D2).** Read features and `default-features`. Classify TLS provider selection for reqwest, rustls and the libp2p TLS crates into Q3, Q4 and A7. Exit check: fixtures where the same crate is classical and hybrid depending only on features, matching what the crate documentation says for the fixture's version.
5. **First Semgrep rules (D3, D4).** Target about twelve rules, one or two per class:
   - Q2: key wrap or seal calls using X25519 or ECDH (crypto_box, hpke classical suites, ECIES style helpers) in a function that also writes to storage or a network client.
   - Q3 and Q4: explicit provider install calls, TLS client builders with and without a post-quantum preference.
   - Q5: did:key or public-key-as-identifier construction with a fixed Ed25519 multicodec prefix.
   - Q6 and Q7: sign and verify calls on Ed25519, ECDSA and RSA types, split by presence of an expiry or max-age check in the same function.
   - Q1: SHA-1, MD5 and similar constructors.
   - A1 to A4: literal `alg` strings on sign paths, `len() == 64` and `== 32` style checks against registry sizes, identifier length constants below the smallest PQ key encoding, signed structs with an algorithm field never read.
   Exit check: each rule has a positive and a negative instance and passes corpus validation. A8 and the cross-file half of A4 are deferred (OQ-7).
6. **Outputs.** CycloneDX CBOM 1.6, SARIF 2.1.0, human report (SHL-12 to SHL-14). Exit check: CBOM validates against the CycloneDX 1.6 JSON schema, SARIF validates against the 2.1.0 schema, and all three derive from one native result with no extra facts.
7. **Policy and gating.** `shorline.toml`, declared context, baselines with `reason` and `expires`, `--as-of`. Exit check: an expired baseline entry stops suppressing, an entry without a reason is rejected, and an undeclared context caps confidence.
8. **Labeled corpus.** About 20 small instances to start, with vulnerable, fixed and look-alike variants for each rule and each catalog entry. Exit check: `corpus-validate` passes, and every rule is exercised by at least one positive and one negative instance.
9. **Validation on Twigpine/node, read-only.** Check out `cc9ad3f86f2bd41728ecd8f1515db47c1088b2ca` (the review's pinned commit) into a scratch directory, run the tool with a Twigpine policy file, and compare to the table in SPEC appendix A. The scan runs under no network. Produce `docs/VALIDATION.md` with matches, misses, extras and for each a decision. Nothing is written to the Twigpine repository.
10. **Docs and a 60-second quickstart.** Install from GitHub, one example, one gating example for CI.

Phase 1 is done when the success criteria below hold. The first public release is a separate decision for the owner.

## Phase 2: more languages and inputs

Order by how much of the work is reusable. The taxonomy, registry format, policy engine and outputs carry over. Only detection changes.

- Go: `go.sum` and `go.mod` as the lock layer, Semgrep rules for the standard library `crypto` packages and `golang.org/x/crypto`. Go is already covered in IBM's tools, so the value here is classification, agility and gating, not detection.
- TypeScript and JavaScript: `package-lock.json` and similar, rules for `node:crypto`, WebCrypto and the common JOSE and signing libraries.
- Python: `uv.lock`, `poetry.lock` and requirements, rules for `cryptography` and friends.
- Non-source inputs: PEM and DER headers, rustls and OpenSSL configuration, SSH key files. Overlaps with cbomkit-theia, so interoperate through CBOM and do not duplicate it.
- Feature resolution (OQ-5), an aliasing pass (OQ-6) and a small syntax-tree pass for cross-file checks (OQ-7).
- Interop: read and merge CBOMs from other tools so a report can combine them.

Any contact with the sonar-cryptography or CycloneDX projects (comments, issues, PRs) waits for the owner's explicit decision, per the standing GitHub write rule.

## Success criteria (proposed, to be confirmed at phase 0 exit)

- Appendix A reproduction: every row of the table in SPEC appendix A is found with the expected class, or has a recorded reason for the difference. No unexplained misses.
- Corpus: `corpus-validate` passes, with every rule having at least one positive and one negative instance.
- Precision: on the Twigpine validation run, no finding at medium confidence or higher is judged a false positive after manual review. Low-confidence findings are tracked but not counted.
- Static-only: the no-network test passes, and a scan of a tree containing a malicious `build.rs` does not execute it (test fixture with a file that would write a marker if run).
- Output validity: CBOM and SARIF both validate against their published schemas on every corpus instance.
- Determinism: two scans of the same tree produce byte-identical native JSON.
- Usable in CI: a gating run exits 1 on a seeded Q2 and exits 0 on the same tree with the finding baselined with a future expiry.
- Speed: a scan of a mid-size Rust workspace finishes in about a minute. This is a guess to check on the Twigpine run, and it is not a hard requirement.

## Risks

- **IBM ships Rust support first.** sonar-cryptography #549 and #472 are open as of 2026-12-04, and the maintainers asked for a parser proof of concept on #472. If Cargo.lock detection lands there, the inventory part stops being a gap. Mitigation: the value is classification, agility and gating, and CBOM interop keeps the tools composable. Recheck both issues before each phase.
- **Dependency-only findings are noisy.** A lockfile lists what can be built, not what runs (SHL-10). Mitigation: Q10 with low confidence, excluded from gating.
- **Context is not in the source.** HNDL severity depends on data lifetime and who can see ciphertext. Mitigation: declared context in a policy file, and a loud `context: undeclared` otherwise. The risk is that most users never write the policy file, and the output stays at default severities.
- **Semgrep Community limits.** No cross-file taint, so some agility checks will be shallow or deferred (OQ-7).
- **Feature resolution.** Without running cargo, the tool can misjudge which TLS backend is built. Mitigation: confidence caps, and the `cargo metadata` JSON option (OQ-5).
- **Catalog rot.** Crates change features and add PQ support. Mitigation: versioned catalog, a fixture per entry, and a recheck of the top entries each release. The catalog needs an owner.
- **Standards churn.** CycloneDX 1.7, hybrid signature naming and PQ crate maturity are moving. Mitigation: classes and registry are data, versioned, and class IDs are never reused.
- **Audience is unproven.** A scanner has a narrower audience than a primitive. The first user is the author's own Twigpine work, and the validation run is the first test of whether the output changes a decision. If it does not, stop at the MVP.
- **False reassurance.** A clean report says nothing about runtime negotiation or about code outside the scan. The report footer and README say so.
- **Maintenance load.** The author already maintains several audit tools. Keep scope small: Rust only for phase 1, no new infrastructure.
