# shorline specification, draft v0

Status: draft, 2026-12-04. Nothing here is implemented. Clause IDs (SHL-n) are stable handles for tests and findings. Wording in lowercase "must" and "should" follows RFC 2119 meaning.

Contents: SHL-1 scope, SHL-2 terms, SHL-3 algorithm registry, SHL-4 finding classes, SHL-5 exposure classification, SHL-6 agility checks, SHL-7 detection sources, SHL-8 crate catalog, SHL-9 confidence, SHL-10 dependency evidence against usage evidence, SHL-11 native result, SHL-12 CBOM output, SHL-13 SARIF output, SHL-14 human report, SHL-15 policy and exit codes, SHL-16 corpus and labeling, SHL-17 static-only guarantees, SHL-18 versioning, SHL-19 open questions, appendix A (Twigpine worked example).

## SHL-1 Scope

SHL-1.1 The tool inventories cryptographic use in a source tree that contains Rust, and classifies each use as defined in SHL-4 to SHL-6.

SHL-1.2 The tool reads files only. It must not build the target, run `cargo`, execute build scripts or procedural macros, load target code, or open a network connection (SHL-17).

SHL-1.3 Non-goals: runtime negotiation results, binary and container scanning, exploit generation, patch generation, and general vulnerability matching (the job of `cargo audit`).

SHL-1.4 MVP language is Rust. Other languages are phase 2 (see PLAN.md) and reuse SHL-2 to SHL-6 and SHL-11 to SHL-15 unchanged.

## SHL-2 Terms

SHL-2.1 Shor-broken: an algorithm whose security rests on integer factoring or discrete logarithms (RSA, finite-field DH, elliptic-curve DH and signatures, EdDSA). A cryptanalytically relevant quantum computer breaks these in polynomial time. NIST IR 8547 tables 2 and 4 list the approved ones as quantum-vulnerable (https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf).

SHL-2.2 Grover-only: symmetric ciphers, MACs, KDFs and hashes, where a quantum computer gives a square-root speedup on search and not a break. Margin is preserved at 256-bit keys and digests. The registry (SHL-3) lists the parameters the tool treats as acceptable.

SHL-2.3 HNDL (harvest-now-decrypt-later): a confidentiality exposure where data protected by a Shor-broken key establishment or key transport can be recorded today and recovered later. It requires an observer who can collect the ciphertext or handshake.

SHL-2.4 Forgery-later: an authenticity exposure where a Shor-broken signature or identity can be forged after the break. It requires that the artifact or identity must remain trusted past the break.

SHL-2.5 Agility: the ability to change an algorithm, key type or parameter set without changing the format or protocol. An agility finding says the code assumes one algorithm. It is independent of SHL-2.1 to SHL-2.4 and is reported separately.

SHL-2.6 Hybrid: a construction that combines a classical and a post-quantum algorithm so that breaking one does not break the whole (for example the X25519MLKEM768 key exchange group). A hybrid use is a mitigation.

## SHL-3 Algorithm registry

SHL-3.1 The tool ships a registry that maps algorithm names, curve names, OIDs, multicodec codes and crate API items to a family and a quantum class. The registry is data (TOML), versioned (SHL-18), and loaded at startup. Detection rules (SHL-7) refer to registry keys, not to class IDs, so that a registry update reclassifies without editing rules.

SHL-3.2 Each registry entry has: `id`, `family`, `function` (one of `key-establishment`, `signature`, `hash`, `mac`, `kdf`, `aead`, `block-cipher`, `stream-cipher`, `kem`, `pke`, `drbg`, `other`), `quantum` (one of `shor-broken`, `grover-only`, `pq-standard`, `classical-weak`, `unknown`), `min_params` where parameters matter, and `refs` (URLs).

SHL-3.3 Initial entries, by class:

- shor-broken, signature: RSA (PKCS#1 v1.5, PSS), ECDSA (P-256, P-384, P-521, secp256k1), EdDSA (Ed25519, Ed448).
- shor-broken, key establishment or transport: X25519, X448, ECDH (P-curves), finite-field DH, RSA-OAEP and RSA key transport, ECIES-style constructions.
- grover-only: SHA-2 and SHA-3 families at 256-bit digests or larger, HMAC and HKDF over those, AES-256, ChaCha20-Poly1305 and XChaCha20-Poly1305 (256-bit keys), BLAKE2 and BLAKE3.
- pq-standard: ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), and the stateful hash-based schemes LMS and XMSS (NIST SP 800-208). Sources: https://csrc.nist.gov/pubs/fips/203/final and the FIPS 204 and 205 pages in the same directory structure.
- classical-weak (not a quantum finding): MD5, SHA-1, RC4, DES, 3DES, RSA below 2048 bits.

SHL-3.4 AES-128 and SHA-256 are Grover-only and acceptable by default. NIST IR 8547 places AES-128 key search in security category 1 and SHA-256 collision search in category 2. A policy file may raise the floor (SHL-15.4).

SHL-3.5 The registry must record, for each pq-standard entry, whether the tool has seen it used alone or in a hybrid, because PQ-only use is a separate finding (Q9).

## SHL-4 Finding classes

Every finding has exactly one exposure class from Q0 to Q10 and zero or more agility classes from A1 to A8 (SHL-6). Classes are stable. New classes get new numbers.

SHL-4.1 Q0, safe primitive. A Grover-only or pq-standard primitive at acceptable parameters. Severity info. Reported for inventory completeness, and never gates CI.

SHL-4.2 Q1, classically weak primitive. MD5, SHA-1, RC4, DES, 3DES, RSA below 2048 bits, or similar. Not a quantum problem. Reported because a CBOM reader expects it, and so that SHA-1 style findings (for example git object ids) are not confused with quantum findings. Severity from context.

SHL-4.3 Q2, HNDL key establishment on a durable-ciphertext path. A Shor-broken key establishment or key wrap protects data that is stored or transmitted in a form a third party can collect: encrypted blobs at rest in shared storage, envelopes pinned to a public network, backups. Highest HNDL severity.

SHL-4.4 Q3, HNDL network transport, classical only. A TLS, QUIC or similar stack in use whose selected provider or configuration offers no hybrid or post-quantum key exchange group. Severity from what crosses the connection, which the scanner usually cannot see (SHL-5.4).

SHL-4.5 Q4, mitigated HNDL. A hybrid key exchange is preferred or enforced (for example rustls with `prefer-post-quantum` over the aws-lc-rs provider). A positive finding. It never gates CI. It exists so a report shows what is already done, and so a regression to Q3 is visible.

SHL-4.6 Q5, forgery-later on an identity that is the key. A name, address or identifier that is a raw Shor-broken public key or a hash of one with no rotation or binding path (did:key with Ed25519, SSH host keys used as identities, public keys as account IDs). Highest forgery-later severity, because the identity cannot move to another algorithm.

SHL-4.7 Q6, forgery-later on a long-lived signed artifact. Certificates, attestations, release signatures, receipts, signed log entries, tokens with no expiry or a long one, anything archived. Severity grows with declared lifetime.

SHL-4.8 Q7, forgery-later on an ephemeral signature. Per-request authentication, short-lived tokens, handshake authentication, bounded replay windows. Low by default. The finding says the signature is Shor-broken and bounded in time, so the owner can confirm the bound is enforced.

SHL-4.9 Q8, key owned by an external system. A Shor-broken key whose algorithm the project cannot change because a chain, a CA or a third-party protocol fixes it (secp256k1 signing for an EVM chain, Arweave and Irys item signature types). Reported as external, with the blocker named.

SHL-4.10 Q9, PQ-only or unaudited PQ implementation. A pq-standard algorithm used alone, without a classical partner, or provided by a crate the registry marks as unaudited or pre-1.0. Informational to medium. The class exists because the sensible migration step today is a hybrid.

SHL-4.11 Q10, undetermined. A cryptographic crate is present in the dependency graph but no use was found, or a use was found whose algorithm could not be resolved. Always low confidence. It is the honest answer when dependency evidence exists without usage evidence (SHL-10).

## SHL-5 Exposure classification

SHL-5.1 Classification is a function of (registry entry, call context, declared context). Registry gives the quantum class of the algorithm. Call context is what the code does with it (key wrap, sign, verify, handshake, derive). Declared context is facts the scanner cannot see in source, given in the policy file (SHL-15.2).

SHL-5.2 Decision procedure for a Shor-broken use:

1. If the function is key establishment or key transport: if the same call path or provider is hybrid, emit Q4. Otherwise if the context indicates durable third-party-visible ciphertext, emit Q2. Otherwise if it is a transport or handshake, emit Q3.
2. If the function is signature or verify: if the signed subject is an identifier (the signature or key is the name), emit Q5. If the artifact is declared long-lived, or has no expiry in its type, emit Q6. If it carries an expiry or replay window within the policy bound (default 24 hours), emit Q7. If the key belongs to an external system, emit Q8. Otherwise emit Q6 with confidence low.
3. If the algorithm is Grover-only or pq-standard, emit Q0, or Q9 under SHL-4.10.
4. If the algorithm is classical-weak, emit Q1.
5. If it cannot be resolved, emit Q10.

SHL-5.3 Severity (info, low, medium, high) is derived as follows. Defaults:

| Class | Default severity | Raised to high when | Lowered when |
|---|---|---|---|
| Q0 | info | never | n/a |
| Q1 | low | declared security-relevant | n/a |
| Q2 | high | n/a | declared ciphertext never leaves a trust boundary |
| Q3 | medium | declared data lifetime exceeds policy horizon | declared private network only |
| Q4 | info | never | n/a |
| Q5 | high | n/a | declared identity is internal and rotatable |
| Q6 | medium | declared lifetime exceeds policy horizon | declared lifetime under 1 year |
| Q7 | low | never | n/a |
| Q8 | low | n/a | n/a |
| Q9 | low | n/a | n/a |
| Q10 | low | never | n/a |

The numbers in this table are the Phase 1 defaults, taken from the manual Twigpine review (appendix A), to be revisited after a second real-world repo (OQ-3).

SHL-5.4 The tool must not claim a runtime fact it cannot observe. A Q3 or Q4 finding states what the configuration allows ("provider offers X25519MLKEM768"), not what a peer negotiates. The report footer repeats this once per run, and recommends a live handshake capture to confirm.

SHL-5.5 If no declared context exists, durable-ciphertext and lifetime judgments cannot be made. The tool then emits the finding at the default severity with confidence capped at medium and `context: undeclared` in the result, so the reader knows the severity is a default.

## SHL-6 Agility checks

SHL-6.1 Agility findings carry a class A1 to A8, and attach to a location (file and line). They are independent of the Q class and listed in their own section of every output.

SHL-6.2 A1, hardcoded algorithm. A string or constant naming one algorithm is written on a sign or verify path (`alg="ed25519"`, a fixed multicodec prefix as the only accepted key type, a `match` with one arm).

SHL-6.3 A2, fixed-length signature or key check. A length comparison against a classical size on a value that would change under a different algorithm: signature length 64, public key length 32, an exact base64 length for a 64-byte signature, a fixed-width hex field for key material. The registry supplies the sizes to look for (Ed25519 64 and 32, P-256 64 and 33 or 65, and so on).

SHL-6.4 A3, identifier length cap. A cap on an identifier that holds or encodes a public key, below the encoded size of the smallest pq-standard key. The check compares the cap to the registry's encoded sizes (ML-DSA-44 public key 1312 bytes per FIPS 204).

SHL-6.5 A4, missing or unenforced algorithm tag. A serialized signed artifact with no algorithm field, or a field that is parsed but never read on the verification path. Detection of the second case is only possible within one crate and is reported at medium confidence.

SHL-6.6 A5, concrete key type in a public API. A public function signature or public type exposes a concrete classical key type (for example `ed25519_dalek::SigningKey`) rather than a local wrapper or trait. Downstream callers then cannot move without a breaking change.

SHL-6.7 A6, single-signature container. A signed structure that can hold exactly one signature value, with no list or second slot, where dual signing would be the migration step.

SHL-6.8 A7, provider or feature pinned classical. A manifest feature or provider installation that selects a crypto backend with no hybrid or post-quantum key exchange (for example a TLS client feature set that resolves to the ring provider), where an alternative exists. Detected from `Cargo.toml` features, `Cargo.lock` package presence and explicit provider install calls.

SHL-6.9 A8, no version in signed bytes. The byte string that is signed carries no format version or domain-separation prefix, so a second format cannot be added without ambiguity. Detection is heuristic and is reported at low confidence. Calls inside error-mapping adapters (`map_err`, `ok_or`, `ok_or_else`, `context`, `with_context`) are not treated as building the signed bytes. A helper not named as a signing-input constructor counts only when its returned value is built (formatted, concatenated, extended or serialized), not merely read. Arguments holding a key or keypair are not treated as signed bytes. A version carried in a serialized struct field or in a constant defined elsewhere is not seen.

## SHL-7 Detection sources

SHL-7.1 D1, `Cargo.lock`. Parse every `Cargo.lock` found. Extract `name`, `version`, `source`, `checksum` and `dependencies` for each package, and build the dependency graph. Cargo documents the lockfile layout at https://doc.rust-lang.org/cargo/reference/resolver.html. Match package names against the crate catalog (SHL-8). D1 yields dependency evidence only (SHL-10).

SHL-7.2 D2, `Cargo.toml`. Parse manifests (package, workspace, dependencies, features). Record explicitly enabled features on cataloged crates, and `default-features = false`. D2 is the source for A7 findings and for provider selection in Q3 and Q4.

SHL-7.3 D3, source rules. Semgrep Community Edition rules over `*.rs`. Each rule has an ID, a class or agility class, a registry key, and a pattern. Rules must be validated on labeled corpus instances (SHL-16) before shipping. Semgrep is chosen to match the author's other audit tools and to keep language 2 cheap.

SHL-7.4 D4, configuration and structure in code. Explicit provider installation (for example `aws_lc_rs::default_provider().install_default()`), TLS client or server config builders, and group or cipher suite lists. Detected by D3 rules, and cross-checked against D2. D4 also includes the bounded Rust structural pass: local wrapper, `use` import, and `pub use` propagation, cross-file algorithm-tag checks, and signing-byte format checks. It never invokes Rust tooling and never executes target code. A Rust file nesting inline `mod` blocks more than 256 deep fails the scan as an operational error. Q7 propagation requires an expiry or replay check tied to the signed artifact and enforced on a rejecting path before verification, inside the function that calls the verify wrapper. A helper called before verification on a rejecting path is credited when it takes the signed artifact and enforces freshness in its own body, one hop only, resolved by type or by a method name unique in the scanned code. Freshness after verification, or in a different function that is not such a helper, is still not credited. The age form counts as a freshness comparison only when it subtracts the artifact's timestamp from the current time (`now - created`, or `now.saturating_sub(created)` and similar) and compares the result against a max-age or window bound, so a check that only rejects timestamps in the future is not credited. An expiry that falls back to a default when the field is absent (`unwrap_or`, `unwrap_or_default`, `map_or`, a `None` match arm, or the `else` of an `if let Some`) is not credited, because an artifact without that field never expires; a form that rejects the missing field (`ok_or(..)?`, or an arm that returns) is. A signing call is classified Q7 when the bytes it signs are built by a function whose every in-repo, non-test verifier enforces freshness under these rules, the object each verifier checked is connected to the arguments it passes to that function, and the signer puts a current time or a nonce into those bytes. A function with a generic, `impl` or `dyn` parameter type never links a signer to a verifier, and a Semgrep Q7 match in the verifier does not count as freshness on its own. With no such verifier, the call stays Q6. Linkage cannot see verifiers outside the scanned code: a long-lived signer that shares a non-generic byte builder with a fresh in-repo verifier, while its own verifier lives elsewhere, can be classified Q7. The rejecting check must run on every path to the verify call, so a check inside a closure, a loop, an `else if`, or another branch is not credited. Each `||` branch is judged alone: a branch combined with `&&` or negated is not credited, and the field compared against the current time must itself belong to the signed artifact. Local bindings are resolved in statement order. Expanding `pub use` aliases is bounded, and a chain that exceeds the bound fails the scan as an operational error. Receiver types are inferred only for parameters, explicitly typed locals, direct `Type::new` or `Type::default` construction, and `self`. Constructor return types, struct literals, clones, trait objects, items or calls inside macro invocation bodies, dynamic trait dispatch, and indirect calls through closures or function pointers are outside the structural model.

SHL-7.5 D5, non-source artifacts. PEM and DER certificates and keys, OpenSSH public and private key headers, and TLS configuration files are parsed directly without executing external tools. Private key material is never copied into any output. Binary inputs larger than 1 MiB are skipped. Artifact findings whose every location is a test path (the same rule that keeps test code out of the Semgrep and Rust passes) are reported with scope `test`.

SHL-7.6 Each finding lists the detection sources that produced it. External CycloneDX evidence imported with `--merge-cbom` uses the source tag `CBOM`. A finding with only D1 is Q10 (SHL-10).

SHL-7.7 Workspaces. Where several `Cargo.lock` or manifests exist, findings are attributed to the nearest manifest. By default, feature unification across workspace members is not modeled in the MVP; callers may optionally pass a pre-generated `cargo metadata` JSON file (`--cargo-metadata PATH`) for exact resolved features without violating SHL-17.1 (OQ-5).

## SHL-8 Crate catalog

SHL-8.1 The catalog maps crate names, and optionally version ranges, to capabilities. It is data (TOML), versioned, and shipped inside the tool. A user may add or override entries with a file passed on the command line. This answers one of the open questions in sonar-cryptography #549 (embedded or external) with "both".

SHL-8.2 Entry fields: `crate` (the canonical package-name spelling for every ecosystem), `ecosystem` (`rust`, `go`, `npm`, or `pypi`, default `rust`), `versions` (semver range, optional), `provides` (list of registry keys the crate can provide), `provider_role` (`tls-backend`, `primitive`, `protocol`, `wrapper`, `none`), `hybrid_capable` (bool, with the version or feature that enables it), `audit_status` (`audited`, `unaudited`, `unknown`, with a URL), and `refs`. The parser accepts `package` as a compatibility alias in user override files, but shipped catalog data and new entries use `crate`.

SHL-8.3 Initial catalog scope: ring, aws-lc-rs, aws-lc-sys, rustls, tokio-rustls, hyper-rustls, reqwest (TLS feature mapping), native-tls, openssl, boring, ed25519-dalek, curve25519-dalek, x25519-dalek, k256, p256, p384, ecdsa, rsa, secp256k1, libp2p-tls, libp2p-quic, libp2p-noise, libp2p-identity, quinn, jsonwebtoken, ssh-key, russh, crypto_box, hpke, snow, sha1, md-5, sha2, sha3, hkdf, hmac, chacha20poly1305, aes-gcm, ml-kem, ml-dsa, slh-dsa. This list is a starting set. Each entry's `provides`, `hybrid_capable` and `audit_status` must be verified against the crate's own documentation and release notes when the catalog is built, with the version checked. No entry may be added from memory.

SHL-8.4 `Cargo.lock` gives versions. A catalog entry that depends on a feature (for example a TLS feature that selects a backend) is resolved against D2. If the feature cannot be determined, the finding is Q10 or the relevant class with confidence low.

## SHL-9 Confidence

SHL-9.1 Every finding has a confidence of `high`, `medium` or `low`, and a list of evidence items, each with a source (D1 to D5 or CBOM), a location and a short note.

SHL-9.2 High: usage evidence from D3 or D4 at a specific location, resolved to a registry entry, and (where relevant) consistent with D1 and D2. Medium: D2 plus D1 agree on a provider or algorithm but no direct usage location, or D3 usage with an unresolved parameter. Low: D1 only, a heuristic rule (A8), or context undeclared (SHL-5.5).

SHL-9.3 Confidence never raises severity. It controls whether a finding can gate CI (SHL-15.3).

## SHL-10 Dependency evidence against usage evidence

SHL-10.1 A crate in `Cargo.lock` proves it can be built into some target in the workspace. It does not prove that the algorithm runs, that the crate is linked into the shipped binary, or that a feature is on. The tool must not state otherwise.

SHL-10.2 A dependency-only hit emits Q10 with the crate, its catalog capabilities and the lockfile path as evidence, and nothing stronger. This follows the distinction drawn in sonar-cryptography #549 between dependency evidence and evidence of use.

SHL-10.3 When D3 later finds usage in the same crate or workspace member, the Q10 finding is replaced by the concrete finding and the D1 evidence is attached to it. Findings are keyed by (algorithm, location, detection source set), so one use produces one finding.

SHL-10.4 Dev-dependencies and build-dependencies are tagged by scope where the manifest allows, and excluded from gating by default.

## SHL-11 Native result

SHL-11.1 The native format is JSON with a top-level `schema` string (`shorline/result/0`), `tool` and `taxonomy` and `registry` and `catalog` versions, the scan root, a list of `findings`, a list of `inventory` entries (everything seen, including Q0), and `summary` counts. `exclusions` lists the active policy path excludes (SHL-15.2), and `excluded_errors` lists every Semgrep error those excludes tolerated, with its path and type, so a reader can see what was not analyzed. CBOM, SARIF and the human report are views over this result and must not contain facts that are missing from it.

SHL-11.2 A finding has: `id` (stable hash of rule, normalized path and algorithm), `class` (Q0 to Q10), `agility` (list), `severity`, `confidence`, `algorithm` (registry key), `function`, `locations`, `evidence`, `context` (`declared` or `undeclared`), `refs`, and `note`. Findings imported from an external CBOM also carry `bom_ref` and `cbom_properties` so metadata preserved in the CycloneDX view is present in the native result.

SHL-11.3 Paths are relative to the scan root and use forward slashes. Output order is deterministic: severity, class, path, line.

## SHL-12 CBOM output

SHL-12.1 Target CycloneDX 1.6. Accept 1.7 as an output option once the field set in use is confirmed identical. Both schemas define `cryptoProperties`, `algorithmProperties` and the occurrence evidence used below (https://github.com/CycloneDX/specification/tree/master/schema).

SHL-12.2 Each inventory algorithm becomes a component of type `cryptographic-asset` with `cryptoProperties.assetType: "algorithm"`. Mapping:

| Result field | CycloneDX field |
|---|---|
| registry `function` | `algorithmProperties.primitive` (signature, key-agree, kem, hash, mac, kdf, block-cipher, stream-cipher, ae, drbg, other) |
| registry parameter set | `algorithmProperties.parameterSetIdentifier` |
| curve | `algorithmProperties.curve` |
| call context | `algorithmProperties.cryptoFunctions` (keygen, encrypt, decrypt, digest, tag, keyderive, sign, verify, encapsulate, decapsulate) |
| registry classical strength | `algorithmProperties.classicalSecurityLevel` |
| pq-standard category, or 0 for Shor-broken | `algorithmProperties.nistQuantumSecurityLevel` |
| locations | `evidence.occurrences[].location`, `line`, `additionalContext` |
| crate and version | a library component referenced by `bom-ref`, carrying the `Cargo.lock` path as evidence |

SHL-12.3 `nistQuantumSecurityLevel` is 0 for Shor-broken algorithms, because the CycloneDX schema says "a value of 0 indicates that none of the categories are met". For Grover-only primitives the tool uses the NIST security category from IR 8547 where one is defined, and otherwise omits the field.

SHL-12.4 Fields that CycloneDX has no home for go in `properties` under the `shorline:` namespace: `shorline:class`, `shorline:exposure` (`hndl`, `forgery-later`, `grover-only`, `none`), `shorline:severity`, `shorline:confidence`, `shorline:agility` (comma-separated A IDs), `shorline:context`.

SHL-12.5 The output must validate against the CycloneDX JSON schema for the chosen version. A schema validation check runs in the test suite.

SHL-12.6 Protocol assets (TLS and QUIC configuration) use `assetType: "protocol"` with `protocolProperties.type` set to `tls` and `cipherSuites` only when the cipher suites are named in source. When the provider only implies them, the tool states the provider as a property and does not invent suites.

SHL-12.7 `--merge-cbom PATH` is repeatable and imports CycloneDX 1.6 JSON documents. Imported `cryptographic-asset` components are mapped to registry keys where possible, tagged with `CBOM` evidence, deduplicated against native findings by algorithm and normalized path, and emitted with their imported `bom-ref` and component properties preserved. If two imported or generated references collide, later references receive a deterministic suffix so the emitted document never reuses a `bom-ref`. Malformed JSON, non-CycloneDX input, and other spec versions are operational errors. Imported component properties are metadata, not secret storage: values carrying private-key markers are replaced with a redaction marker, oversized values are omitted behind a marker, and the imported property count is capped.

## SHL-13 SARIF output

SHL-13.1 SARIF 2.1.0 (https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html). One rule per class and per agility class, rule IDs `SHL-Q2`, `SHL-A3` and so on. One result per finding. Inventory-only Q0 and Q4 entries are omitted by default and available with `--include-info`.

SHL-13.2 Level mapping: high is `error`, medium is `warning`, low and info are `note`.

SHL-13.3 Each rule sets `properties.security-severity` (high 8.0, medium 5.0, low 2.0) so GitHub code scanning displays severity. GitHub documents the field and its bands in https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning. Using SARIF on GitHub is optional and the file is a plain artifact elsewhere.

SHL-13.4 `partialFingerprints` carry the stable finding ID so results track across commits. Evidence beyond the primary location goes in `relatedLocations`. `properties` on each result carry class, exposure, confidence and context.

## SHL-14 Human report

SHL-14.1 Grouped as: HNDL exposure, forgery-later exposure, agility, mitigated, inventory (Grover-only and other). Each finding is one line of title and one line of location, plus confidence and evidence kinds.

SHL-14.2 The footer states the static-only limits (SHL-5.4), the registry and catalog versions, and whether context was declared.

SHL-14.3 The report is plain text, readable without color, with a `--json` switch for SHL-11.

## SHL-15 Policy and exit codes

SHL-15.1 Exit codes: 0, no gating findings. 1, at least one gating finding. 2, operational failure (missing Semgrep, a manifest that failed to parse, a timeout, or `analysis_incomplete`). Mirrors the sibling audit tools. A Semgrep error attributed to an actively excluded path (SHL-15.2) does not count as `analysis_incomplete`. Errors that name no path, and lockfile or manifest parse errors, still do, even under an excluded path.

SHL-15.2 A policy file (`shorline.toml`) holds declared context and gating rules. Declared context: named surfaces with `paths` globs and facts (`data_lifetime_years`, `ciphertext_exposure` as `public`, `shared`, `private`, `signature_lifetime_years`, `identity_rotatable`). Path excludes: `[[exclude]]` entries with `paths` globs relative to the scan root, a required `reason` and a required `expires` date. An active exclude removes those paths from Semgrep, the Rust structural pass and artifact scanning, and drops findings located only there. An expired entry stops excluding. The tool must not accept an entry without both a reason and an expiry.

SHL-15.3 Gating: by default, a finding gates when its severity is high, its confidence is at least medium, and its class is Q2, Q3, Q5 or Q6. A policy sets the severity threshold, the classes, and a minimum confidence. Q0, Q4 and Q10 never gate unless the policy names them. Findings with scope `dev`, `build` or `test` never gate.

SHL-15.4 Policy may raise the symmetric floor (for example treat AES-128 as a finding) and set `--as-of DATE` so that deadline-based rules can fail only after a date. Deadline defaults are the NIST IR 8547 dates, deprecation after 2030, disallowed after 2035, and are only used when the policy turns them on.

SHL-15.5 Baselines: a baseline file lists accepted findings by ID. Each entry needs a `reason` and an `expires` date. An expired entry stops suppressing. The tool must not accept an entry without both.

## SHL-16 Corpus and labeling

SHL-16.1 The corpus is a directory of small instances, each a synthetic or minimized source or artifact tree with a `labels.toml`. Instances are public-licensed or written for this repo. Third-party code is referenced by pinned URL and commit, not copied, unless the license allows it.

SHL-16.2 Labels list expected findings by (class, agility, algorithm, file, line range) and expected absences. Each instance has positive cases, negative cases (look-alikes that must not fire: a test-only use, a comment, an unrelated `len() == 64`) and the same pattern after the fix where one exists.

SHL-16.3 `shorline corpus-validate` runs the scanner on every instance and compares to labels: every expected finding present, no unexpected finding at medium confidence or higher. A rule that fires on the vulnerable instance and also on its fixed twin fails validation. `corpus-validate` fails with exit 2 when the CBOM and SARIF schemas cannot be loaded.

SHL-16.4 Every rule needs at least one positive and one negative instance before it ships. Every catalog entry needs one lockfile fixture. Artifact formats need positive, negative, and fixed-twin instances where a fixed form exists.

SHL-16.5 Real-project validation (Twigpine/node at a pinned commit) is read-only, produces a comparison table against the manual review, and is stored as a report. The source is not vendored into the corpus.

## SHL-17 Static-only guarantees

SHL-17.1 The scanner reads files. It does not invoke `cargo`, `rustc`, `build.rs`, procedural macros or the target. Dependency resolution comes from the lockfile alone, not from a registry index.

SHL-17.2 No network calls. A test runs the scan under a network namespace with no interface and expects identical output.

SHL-17.3 Semgrep runs with metrics off and with rules loaded from the local repository only.

SHL-17.4 Paths from the scanned tree are never executed, evaluated or used to select a command. Symlinks that leave the scan root are not followed.

## SHL-18 Versioning

SHL-18.1 Four version strings are recorded in every result: tool, taxonomy (this document's class set), registry and catalog. A change that reclassifies an existing input bumps the registry or catalog version, and the CHANGELOG states the old and new class.

SHL-18.2 Class IDs, once released, are never reused. A removed class stays reserved.

## SHL-19 Open questions (settled for Phase 1)

OQ-1 (Settled) Implementation language of the core: **Python + Semgrep for Phase 1 MVP** to reuse corpus and Semgrep plumbing from the sibling audit tools (`ssrf-guard-audit`, `path-guard-audit`), revisiting a Rust core before Phase 2.

OQ-2 (Settled) Declared context when no policy file is present: **no path-name heuristics.** Undeclared context stays at default severities with confidence capped at medium and `context: undeclared` (SHL-5.5).

OQ-3 (Settled) Severity defaults (SHL-5.3): **keep the current SHL-5.3 table** (Q2/Q5 high, Q3/Q6 medium, Q1/Q7–Q10 low, Q0/Q4 info) for Phase 1, and revisit after validating against a second real-world repository.

OQ-4 (Settled) Hybrid recognition: **catalog flag per crate/feature plus targeted rules for known hybrid APIs.** Use IETF hybrid key-exchange naming (`X25519MLKEM768`) where stable, and avoid inventing names for unstandardized hybrid signatures.

OQ-5 (Settled) Feature resolution without `cargo`: **direct `Cargo.toml` feature parsing by default, plus an optional `--cargo-metadata PATH` input** accepting a user-supplied `cargo metadata` JSON file. The tool itself never invokes `cargo`, preserving SHL-17.1.

OQ-6 (Settled) Aliasing and re-exports: **in-file import/alias matching only in Phase 1** (whatever Semgrep Community handles natively). Phase 2 adds the bounded cross-file structural pass for local wrappers, `use` imports, and `pub use` aliases. Cross-crate re-exports remain out of scope and are a static-only limitation.

OQ-7 (Settled) Cross-file reasoning: **Phase 1 defers cross-file checks (A8 and the cross-file half of A4) to Phase 2** (via a small syntax-tree pass), keeping Phase 1 strictly within Semgrep Community's single-file capabilities. The Phase 2 pass implements those checks without invoking Rust tooling.

OQ-8 (Settled) CycloneDX version and upstreaming: **target CycloneDX 1.6 as the default** (with 1.7 as an opt-in once confirmed identical for the fields in SHL-12). Any upstream proposal for `shorline:` properties waits for the owner's explicit decision after Phase 1.

OQ-9 (Settled) Relationship to `sonar-cryptography` #549 and `cbomkit`: **stay separate and interoperate through CycloneDX CBOM** for Phase 1; revisit deeper integration after the MVP proves what classification and agility checks add.

OQ-10 (Settled) PQ-only signatures (Q9): **keep Q9 informational/low by default** (non-gating) until standards and guidance on hybrid vs. PQ-only signatures stabilize.

OQ-11 (Settled) Dates: **deadline-based rules (NIST IR 8547: 2030/2035) stay opt-in** via policy and `--as-of DATE` (SHL-15.4).

## Appendix A: Twigpine/node worked example

Source: `/workspace/twigpine-pq/REPORT.md`, a manual, static, read-only review of Twigpine/node `origin/main` at `cc9ad3f86f2bd41728ecd8f1515db47c1088b2ca` (2026-12-03). The review was not built or run, and its caveats carry over here. The table is the expected classification the tool should reproduce, not a result. Locations are the review's own and may have moved.

| Use in the review | Expected class | Agility | Review severity | Review reason |
|---|---|---|---|---|
| Identity keypair, `ed25519_dalek` types in the public API (`identity.rs`) | Q5 | A5 | Not rated separately | Same key as the DID |
| Withheld-blob envelope, X25519 wrap of a content key, ciphertext pinned to IPFS (`encrypt.rs`, `encrypted_pin.rs`) | Q2 | A4 | High | Durable ciphertext, key wrap falls to Shor |
| Outbound HTTPS, reqwest 0.12 `rustls-tls` selecting ring | Q3 | A7 | Medium | Classical X25519 only, private repo data in push case |
| libp2p-quic and libp2p-tls via aws-lc-rs, `prefer-post-quantum` | Q4 | none | Mitigated | Hybrid group preferred |
| `did:key` Ed25519 identities (`did.rs`: 0xed01 prefix, 64-character cap) | Q5 | A1, A3 | High | The DID is the public key, no rotation |
| RFC 9421 request signatures (`http_sig.rs`, hardcoded `alg`, `alg` parsed but not enforced, 300 s window) | Q7 | A1, A4 | Not rated separately | Bounded lifetime |
| P2P gossip signature check requiring exactly 86 base64url characters (`p2p/mod.rs`) | Q7 | A2 | Low-Medium | Fixed length, no alg |
| Node push receipts (`cert.rs`, v1 signed bytes have no version, v2 staged) | Q6 | A8 | Medium-High | Long-lived provenance claims |
| Ref-update certificates and attestations, not yet on the wire | Q6 | A1, A2, A4 | Medium (future) | Cheapest to fix now |
| ANS-104 / Arweave anchors, Ed25519 sigtype only | Q6 and Q8 | none | Medium | Permanent storage, format has no PQ type |
| UCAN tokens, `exp` optional | Q6 | A4 | Low-Medium | Node refuses unbounded chains, other consumers might not |
| Operator heartbeat, secp256k1 on Base | Q8 | none | n/a | Chain level |
| SHA-256, HKDF, HMAC-SHA256, XChaCha20-Poly1305 at 256-bit | Q0 | none | n/a | Grover-only |
| Git object ids with SHA-1 | Q1 | none | n/a | Classical weakness, not quantum |
| Postgres TLS via sqlx `tls-rustls-ring` | Q3 | A7 | Low | Usually a private link |

Differences to resolve. The review rated some items by judgment that the tool will only match if context is declared (for example "private network" for Postgres). The tool should surface the default severity and the missing context, and the policy file in the Twigpine validation run should declare those facts so the comparison is fair.

Acceptance test: run the tool at the pinned commit with a Twigpine policy file and compare against this table row by row. Misses and extras are recorded in a validation report, and each is either a rule or catalog fix or an accepted difference with a reason.
