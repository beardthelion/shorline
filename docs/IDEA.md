# Idea: pq-inventory

Status: draft v0, 2026-12-04.

## Problem

Migration to post-quantum cryptography starts with knowing what you have. That part is well understood and tools exist for it. The part that is still manual is deciding what to fix first and noticing what will be hard to change.

NIST IR 8547 (final, October 2026) sets the timeline: quantum-vulnerable public-key cryptography is deprecated after 2030 and disallowed after 2035 under NIST standards and guidelines. ECDSA, EdDSA and RSA signatures, finite-field and elliptic-curve DH and MQV, and RSA key establishment all appear in its tables of quantum-vulnerable algorithms. The same report says the 2030 to 2035 window does not move the earlier federal deadlines: high value assets and high impact systems must adopt post-quantum key establishment by December 31, 2030 and post-quantum signatures by December 31, 2031. The report cites Executive Order 14412 and OMB Memorandum M-26-15 for those dates.
Sources: https://csrc.nist.gov/pubs/ir/8547/final and the PDF at https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf (section 4 and tables 2 and 4).

A flat list of "uses RSA, uses X25519, uses Ed25519" does not say which of those matters this year. The useful split comes from the attack, not the algorithm:

- Harvest-now-decrypt-later (HNDL). An adversary records ciphertext or a handshake now and breaks the key exchange later. Only confidentiality is at stake, and only for data that is still sensitive when a capable quantum computer exists. The fix is a hybrid or post-quantum key establishment, and it has to ship before the data is recorded to help.
- Forgery-later. An adversary with a quantum computer derives the private key from a public key and signs as that key. Nothing has to be recorded in advance, but anything that must stay verifiable for years is exposed, and so is any identity whose name is the public key. The fix needs a migration path that exists before the break, which is why identity formats matter more than the signing library.
- Grover-only. Hash functions, MACs and symmetric ciphers lose some margin and stay usable at 256-bit parameters. NIST IR 8547 frames the symmetric and hash side through its security categories, where AES-128 key search is category 1 and SHA-256 collision search is category 2 (same PDF, security strength discussion before table 2).

The second problem is agility. Swapping RSA for ML-DSA is not a one-line change when the code checks `sig.len() == 64`, rejects identifiers longer than 64 characters, hardcodes `alg="ed25519"`, or sits on a TLS provider with no hybrid group. These are visible in source and none of the existing inventory tools look for them.

## Who needs it

- Maintainers of Rust crates and services that are decentralized, long-lived or sign things other people store: source control, package registries, attestations, wallets, node software. They are the ones for whom forgery-later is real.
- Security teams asked to produce a cryptographic inventory for a policy deadline who run Rust services. A CBOM file is the deliverable they have to hand over.
- CI owners who want a gate that fails when new classical-only crypto lands on a path declared long-lived, and that stays quiet otherwise.
- Reviewers of PRs that add a crypto dependency, who want a one-line answer to "what does this do to our migration".

## Prior art and gaps

All counts below were read on 2026-12-04.

**CycloneDX CBOM.** The format, not a scanner. CycloneDX 1.6 and 1.7 define `cryptoProperties` on a component with asset types `algorithm`, `certificate`, `protocol` and `related-crypto-material`. Algorithm properties carry `primitive` (signature, kem, key-agree, hash and others), `parameterSetIdentifier`, `curve`, `cryptoFunctions`, `classicalSecurityLevel` and `nistQuantumSecurityLevel`. Occurrence evidence has `location`, `line` and `additionalContext`. There is no field for HNDL against forgery-later, so that part has to ride in custom properties. Sources: https://cyclonedx.org/capabilities/cbom/ and the schemas at https://github.com/CycloneDX/specification/tree/master/schema (checked: bom-1.6.schema.json, bom-1.7.schema.json).

**sonar-cryptography (CBOMkit-hyperion, IBM and the PQCA).** https://github.com/cbomkit/sonar-cryptography, 101 stars, Apache-2.0, active. A SonarQube plugin that detects cryptographic assets and produces a CBOM. Its README lists Java (JCA, BouncyCastle light-weight API), Python (pyca/cryptography), Go (standard library crypto, partial x/crypto) and C# in development. Rust is not listed. Two Rust issues are open: #472, a proposal for rules covering ring, rustls, RustCrypto and aws-lc-rs, where a maintainer asked for a parsing proof of concept first because the Sonar Rust analyzer may not expose a usable syntax tree, and #549, opened 2026-09-30, to detect crypto crates from `Cargo.lock` and record them as versioned library components. #549 asks open questions this project also has to answer (embedded or external crate catalog, how a multi-algorithm crate maps into CycloneDX, how to keep dependency evidence apart from usage evidence). Two Rust-related pull requests there (#449, #474) are closed. It needs a SonarQube instance.

**cbomkit.** https://github.com/cbomkit/cbomkit, 182 stars. A service that wraps sonar-cryptography for scanning git repositories, plus compliance checks through Open Policy Agent. Same language coverage. Its README notes it does not build the repository before scanning.

**cbomkit-theia.** https://github.com/cbomkit/cbomkit-theia, 50 stars. Detects cryptographic assets in container images and directories: certificates, `java.security`, secrets, OpenSSL config, keys. It is a files and images tool. A Cargo.lock plugin proposal (issue #208) was closed as not planned and redirected to sonar-cryptography #549.

**crypto-detector (Wind River).** https://github.com/Wind-River/crypto-detector, 169 stars, last push 2020-01-28. A cryptography detection tool whose README documents a per-language `search(content, language)` API. Last push was in January 2020, so it predates the PQC standards and has no quantum classification.

**Semgrep rule sets.** At least one public set flags quantum-vulnerable crypto in Python, JavaScript/TypeScript, Go and Java: https://github.com/pe-version/pqc-semgrep-rules (0 stars, last push 2026-04-21). It shows the approach works with Semgrep, and it has no Rust.

**Smaller PQC readiness scanners.** Several small repos exist (for example CipherIQ/cbom-generator, 9 stars, which scans filesystems and ELF linkage, and qubitac/AC-Scanner, 15 stars, TLS and SSH endpoints). None found in the search is Rust-source oriented or separates HNDL from forgery-later. The search tools used here are limited, so read this as "not found", not "does not exist".

**Cargo ecosystem tools.** `cargo-audit` (https://github.com/rustsec/rustsec, 2004 stars) matches `Cargo.lock` against the RustSec advisory database, so it reports known vulnerabilities and not crypto use or migration exposure. `cyclonedx-rust-cargo` (https://github.com/CycloneDX/cyclonedx-rust-cargo, 187 stars) produces an SBOM from Cargo projects. It lists crates and has no cryptographic classification. Neither is a competitor, and the second is a plausible input.

**Gaps pq-inventory targets.**

1. Rust, both the lockfile and the source, without SonarQube.
2. Classification by attack type and context, with severity that follows from it.
3. Agility checks.
4. A CI exit code with a policy file, so an inventory turns into a gate.
5. CBOM and SARIF from the same run.

**Risk to this positioning.** IBM's tools are the natural home for Rust support and #549 is open. If they ship Cargo.lock detection first, the inventory part is no longer a gap. The classification, agility checks and CI gating remain, and the CBOM output should stay interoperable so the two can be used together. Check those issues before each phase.

## Why Rust first

- It is the gap in the incumbent tools today (above).
- The crypto stack in Rust is concentrated in a small number of crates (ring, aws-lc-rs, RustCrypto, rustls and their wrappers), so a maintained catalog covers most real projects. Provider selection is a build-time feature choice, which a static scanner can read from `Cargo.toml` and `Cargo.lock`. rustls exposes `prefer-post-quantum` as a Cargo feature and defaults to the aws-lc-rs provider (https://docs.rs/crate/rustls/latest/features).
- The motivating case, Twigpine/node, is Rust. The manual review there found that a transitive dependency choice (a reqwest TLS feature selecting the ring provider) decided whether outbound HTTPS could negotiate a hybrid group. That is exactly the kind of fact a lockfile and manifest scan finds and a source-only scan misses.
- Semgrep supports Rust as a generally available language (https://semgrep.dev/docs/supported-languages), which keeps the source-rule layer cheap and in line with the author's existing audit tools.
- Later languages can reuse the taxonomy, the policy engine and the output formats. Only detection changes (see `PLAN.md`).

## Worked example

`/workspace/twigpine-pq/REPORT.md` (a manual, static, read-only review of Twigpine/node at `cc9ad3f`) is the model for the output. It built an inventory table, split exposures into HNDL and forgery-later with a severity and a reason for each, noted which uses are Grover-only, listed agility blockers with file and line, and ordered fixes. Appendix A of `SPEC.md` records which parts of that review the tool should reproduce, so the review doubles as the first acceptance test.
