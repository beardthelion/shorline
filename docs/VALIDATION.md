# Twigpine validation report

Date: 2026-12-04
Target: `twigpine/node` at `cc9ad3f86f2bd41728ecd8f1515db47c1088b2ca`
Scanner: shorline 0.1.0, registry 0.1.0, catalog 0.1.0

The target was cloned into a temporary directory and scanned read-only. No files in the target checkout were modified.

## Command and policy

```console
$ shorline scan /tmp/shorline-twigpine \
    --policy /tmp/twigpine-shorline.toml \
    --json /tmp/twigpine-shorline.json \
    --cbom /tmp/twigpine-shorline.cbom.json \
    --sarif /tmp/twigpine-shorline.sarif
```

The policy declared the facts that Appendix A says the scanner cannot see: public long-lived withheld blobs, private Postgres transport, long-lived provenance artifacts, permanent ANS-104 anchors, and non-rotatable `did:key` identities.

```toml
[gating]
min_severity = "high"
min_confidence = "medium"
classes = ["Q2", "Q3", "Q5", "Q6"]
horizon_years = 10

[[surfaces]]
name = "withheld-blobs"
paths = ["crates/twigpine-core/src/encrypt.rs", "crates/twigpine-node/src/encrypted_pin.rs"]
data_lifetime_years = 10
ciphertext_exposure = "public"

[[surfaces]]
name = "postgres"
paths = ["crates/twigpine-node/src/db/**", "crates/twigpine-node/Cargo.toml"]
ciphertext_exposure = "private"

[[surfaces]]
name = "provenance-certificates"
paths = [
  "crates/twigpine-node/src/cert.rs",
  "crates/twigpine-core/src/cert.rs",
  "crates/twigpine-attest/src/**",
  "crates/twigpine-core/src/model/manifest.rs"
]
signature_lifetime_years = 10
ciphertext_exposure = "public"

[[surfaces]]
name = "permanent-arweave-anchors"
paths = ["crates/twigpine-node/src/ans104.rs"]
signature_lifetime_years = 20
ciphertext_exposure = "public"

[[surfaces]]
name = "did-key-identities"
paths = [
  "crates/twigpine-core/src/did.rs",
  "crates/twigpine-core/src/identity.rs",
  "crates/twigpine-attest/src/attestation.rs"
]
identity_rotatable = false
```

## Run result

Wall clock: 24.0 seconds. User CPU: 49.7 seconds. Exit code: 1, expected because five gating findings remained unsuppressed.

Native output summary: 87 findings and 165 inventory entries. Severity counts were 5 high, 14 medium, 41 low and 27 info. The output carried 20 agility labels. Class counts were Q0 26, Q1 1, Q2 1, Q3 2, Q4 1, Q5 2, Q6 15, Q7 1, Q8 4 and Q10 34. Repeated locations of the same rule, path and algorithm are merged into one finding with multiple locations, so these counts are lower than the raw Semgrep match count.

The five gating findings were the public withheld-blob X25519 wrap, the two `did:key` identity constructions, and the two ANS-104 Ed25519 sign/verify paths under the declared 20-year lifetime.

## Row-by-row comparison

| Appendix A row | Result | Evidence in the scan | Decision |
|---|---|---|---|
| Identity keypair, `ed25519_dalek` types in the public API | Match | A5 at `twigpine-core/src/identity.rs:34`, `:88` and `:117`, plus related concrete key exposures in `did.rs` and `encrypt.rs` | Correct. The repeated locations are distinct public API exposures, not duplicates. |
| Withheld-blob envelope, X25519 wrap of a content key | Partial match | Q2 high at `twigpine-core/src/encrypt.rs:136` | The cryptographic wrap is correct. `encrypted_pin.rs` calls the helper rather than the primitive, so it has no separate source hit under the single-file rules. The missing wrap-algorithm agility tag is accepted as a Phase 1 single-file and format-semantics limitation. |
| Outbound HTTPS, reqwest 0.12 `rustls-tls` selecting ring | Match | Q3 medium with A7 at root `Cargo.toml:54` | Correct. It remains undeclared because the policy does not claim what data crosses outbound HTTPS. |
| libp2p-quic and libp2p-tls through aws-lc-rs, `prefer-post-quantum` | Match | Q4 info at `twigpine-node/Cargo.toml:90` | Correct. The scan reports configuration capability, not runtime negotiation. |
| `did:key` Ed25519 identities | Match | Q5 high with A1 at `twigpine-core/src/did.rs:21`; A3 at `did.rs:110` | Correct. A second Q5 at `twigpine-attest/src/attestation.rs:30` is a parallel implementation of the same construction and is a true positive. |
| RFC 9421 request signatures | Match | Q7 low at `twigpine-core/src/http_sig.rs:288`; A1 at `:290`; A4 at `:44` with low confidence | Correct. The 300-second window places it in Q7. Duplicate Q6 at the bounded call is suppressed. |
| P2P gossip signature check with exactly 86 base64url characters | Partial match | A2 at `twigpine-node/src/p2p/mod.rs:511`; conservative Q6 low-confidence at `:426` | The length check is correct. The verification call is hidden behind `identity::verify`, and freshness is enforced in another function, so the Q7 classification is a Phase 1 cross-function miss. The conservative Q6 is retained at low confidence. |
| Node push receipts | Match | Q6 medium at `twigpine-node/src/cert.rs:218` | Correct for the exposure class. A8 is absent because cross-file versioned-format analysis is explicitly deferred to Phase 2. |
| Ref-update certificates and attestations | Match | Q6 medium at `twigpine-core/src/cert.rs:144` and `:158`, and at `twigpine-attest/src/attestation.rs:85` and `:129`; A2 at `cert.rs:241`; A5 at related public APIs | Correct. Agility evidence is partial rather than absent. |
| ANS-104 / Arweave anchors | Match | Q6 at `twigpine-node/src/ans104.rs:928` and `:981`; Q8 at `:96`; A2 at `:957` | Correct. The scan rates Q6 high because the policy declares a 20-year artifact lifetime, while the manual review said medium. This is an intentional policy-driven severity difference, not a classification mismatch. |
| UCAN tokens, `exp` optional | Match | Q6 medium with low confidence at `twigpine-core/src/ucan.rs:312` and `:457` | Correct. The scan cannot prove a universal lifetime bound, so it keeps confidence low. |
| Operator heartbeat, secp256k1 on Base | Match | Q8 at `twigpine-node/src/operator.rs:119` | Correct. |
| SHA-256, HKDF, HMAC-SHA256 and XChaCha20-Poly1305 | Match | 26 Q0 findings, including SHA-256, SHA-384, HMAC-SHA256, HKDF-SHA256 and XChaCha20-Poly1305 uses | Correct. These are informational inventory findings and never gate. |
| Git object ids with SHA-1 | Match | Q1 low at `twigpine-node/src/git/store.rs:33` | Correct. |
| Postgres TLS through sqlx rustls ring | Match | Q3 low with A7 at `twigpine-node/Cargo.toml:130` | Correct. The declared private-network context lowers severity from medium to low. |

## Extras and false-positive review

The scan reports additional Q8 chain-key use in `twigpine-cli/src/name.rs` and `twigpine-cli/src/node_stake.rs`. Manual review confirms these are real external-chain signing or signer-construction paths. They are true positives that the appendix row for the operator heartbeat did not enumerate.

The scan reports low-confidence Q6 at the general identity signing wrappers, the arbitrary-message CLI signing command, icaptcha verification and the P2P event signer. These are conservative consequences of SHL-5.2: no expiry is visible at the cryptographic call, so the scanner cannot prove the artifact is ephemeral. They are not medium-confidence claims.

The remaining Q10 findings are low-confidence unresolved dependency evidence. They are inventory noise by design and never gate.

After manual review, no medium or high-confidence false positives remain in the final output.

## Misses and accepted differences

1. A8 versioned-format analysis is absent. This is accepted for Phase 1 because it needs cross-file reasoning and is deferred by OQ-7.
2. `encrypted_pin.rs` has no separate Q2 hit because it uses the `encrypt.rs` helper. This is accepted single-file static behavior.
3. The P2P gossip verification path is conservative Q6 rather than Q7 because verification and freshness enforcement are indirect. This needs cross-function analysis.
4. The envelope key-wrap algorithm is implicit even though the body cipher has an `alg` field. The current A4 rule is signed-structure oriented and does not model that encryption-format distinction.
5. The ANS-104 severity is high under the declared 20-year lifetime. The manual review's medium rating was judgment-based; the scanner follows the declared policy consistently.

## Phase 2c cross-file re-scan

Date: 2026-12-07. Scanner: shorline 0.3.0 plus the Phase 2c cross-file Rust pass. Target: a local `twigpine-node` checkout at `348d24bf1bc5609f685599dff79847b07056b9f8` (a later commit than the report above, with a locally modified `Cargo.lock`), scanned read-only with `--include-info` and no policy file. The same command run with the 0.3.0 scanner gave the baseline.

| | 0.3.0 | Phase 2c |
|---|---|---|
| Findings | 98 | 143 |
| Gating findings | 3 | 6 |

The pass added 45 findings: 32 Q6 verify-wrapper findings at medium confidence, 9 A8 findings at low confidence and info severity, 3 Q2 wrapper findings, and 1 A4. Only the three Q2 findings gate.

Status of the misses listed above:

1. A8 is now reported, for example at `crates/twigpine-core/src/cert.rs:109` and `crates/twigpine-node/src/p2p/mod.rs:416`. Closed.
2. `encrypted_pin.rs` now has a Q2 at `crates/twigpine-node/src/encrypted_pin.rs:267`. Q2 also propagates to the two callers of `encrypt_and_pin` (`api/repos.rs:2179` and `reconciliation.rs:1813`), which manual review confirms. Closed.
3. Still open. `ingest_ref_update` calls `verify_ref_update` (`p2p/mod.rs:1297`) before it calls the `check_freshness` helper (`p2p/mod.rs:1372`), and the comparison itself lives in that helper. The cross-file pass grants Q7 only when the function that calls the verify wrapper enforces an artifact-bound freshness gate before verification, so the path is reported as Q6 at `p2p/mod.rs:521`. This is an accepted static-analysis limit. Reaching Q7 here would need caller-hop, helper-mediated and post-verification freshness reasoning, and a false Q7 would suppress a real Q6.

Manual review covered the three Q2 findings and the A4 on `Attestation` (`crates/twigpine-attest/src/attestation.rs:34`), which has no algorithm field. The 32 Q6 and 9 A8 findings were not reviewed one by one.

## Phase 2c hand review of cross-file findings

Date: 2026-12-08. Target: `twigpine-node` at `5ffe635`. Reviewed: the 32 `shl.rust.q6.crossfile_verify_wrapper` findings and the 9 `shl.rust.a8.unversioned_signed_bytes` findings.

Q6, 32 findings, 13 true:

- True (long-lived signed artifacts):
  - attestation verify (`twigpine-attest/src/verifier.rs:129`)
  - ref-update certificates (`twigpine-cli/src/cert.rs:390`, `twigpine-core/src/cert.rs:192`, `twigpine-node/src/durable_outbox.rs:1341`)
  - encrypted manifests anchored on Arweave (`twigpine-core/src/encrypted_manifest.rs:323`, `twigpine-node/src/arweave.rs:298`)
  - model release manifests (`twigpine-node/src/api/models.rs:398`, `models/claim.rs:118`, `models/verify.rs:62`)
  - UCAN issue and verify, where `exp` is optional and an exp-less token never expires (`twigpine-cli/src/ucan_cmd.rs:747`, `twigpine-core/src/ucan.rs:404`)
  - mirror proof admission, which deliberately skips `exp` and is bounded only by single-use `jti` (`twigpine-node/src/sync.rs:921`)
  - the CLI `identity sign` of an arbitrary message, reached through the top-level dispatcher (`twigpine-cli/src/main.rs:188`)
- False, 15: RFC 9421 HTTP request signing through `http_sig::sign_request` and the `NodeClient::get_signed`, `get_maybe_signed` and `get_authed` wrappers. The signature covers `created` and a 128-bit nonce, and the server enforces an age window (`HttpSignature::check_created`) plus a nonce ledger. The sign side cannot see the verifier.
  - Sites: `git-remote-twigpine/src/main.rs:508`, `twigpine-node/src/lib.rs:1708`, and in `twigpine-cli/src/` the files `clone.rs:324`, `http.rs:265`, `ipfs_cmd.rs:110`, `mcp.rs:722`, `model.rs:833`, `node.rs:256`, `pr.rs:290`, `protect.rs:155`, `repo.rs:517`, `star.rs:121`, `task.rs:458`, `visibility.rs:173` and `webhook.rs:154`.
  - Considered and rejected: crediting Q7 when the signed bytes include the current time. Long-lived ref-update certificates, push certificates and issue signatures in the same codebase also sign `Utc::now()`, so that rule would turn real Q6 findings into Q7.
- False, 4: freshness is enforced, but in a place SHL-7.4 says is not credited.
  - `auth/mod.rs:434`: `check_created()` is a helper called before verify.
  - `api/register.rs:45` and `api/repos.rs:306`: `exp` is checked after verify inside `verify_token`, under `check_exp=true`.
  - `p2p/mod.rs:521`: the timestamp window and seen-set are checked at ingest, in the caller.

A8, 9 findings, at most 1 true:

- Removed by the precision fixes:
  - `clone.rs:589` and `model.rs:795`: read-only helpers.
  - `identity.rs:144`: keypair loader in the key argument.
  - `encrypted_manifest.rs:71` and `models/claim.rs:25`: error helpers inside `map_err` and `ok_or_else`. The first also hit the `envelope.payload` field-access match.
- Documented limits:
  - `cert.rs:109`: the body has `type = "gitlawb/ref-update/v1"`, set from a constant elsewhere.
  - `p2p/mod.rs:416`: the event has a `v: u32` field.
  - `ans104.rs:369`: the deep hash starts with `b"dataitem"`, `b"1"`, which is the ANS-104 domain and version.
- Arguable true positive, low value: `http_sig.rs:219`, the RFC 9421 signature base, a standard format without a version field.

After the A8 precision fixes, the scan had 138 findings. The five false-positive A8 findings listed above disappeared, and no Q or other agility finding changed. Q6 precision is 13 of 32. A8 precision is at most 1 of 4.

## Rule and implementation fixes made during validation

- Dependency evidence attachment now iterates over a snapshot. Appending evidence while iterating the same list previously caused unbounded memory growth on the real scan.
- The broad `did:key` regex was removed after it produced more than a thousand false positives on ordinary DID strings.
- secp256k1 external-key detection was tightened away from imports and comments toward actual signer construction.
- Hardcoded-algorithm detection now ignores documentation comments.
- Identifier-cap detection now recognizes named constants such as `MAX_METHOD_ID_LEN` and no longer treats Git object-id length validation as a key-identifier cap.
- `sign_b64` and issuer-style signing calls are detected, which covers certificates and UCAN issuance.
- ANS-104 sigtype 2 now has a Q8 rule.
- sqlx `runtime-tokio-rustls` is classified as the ring-backed TLS provider.
- Test-only files and `#[cfg(test)]` regions are excluded from source findings.
- Lockfile-only catalog entries now contribute algorithm inventory entries.
- Grover-only primitives now have dedicated informational inventory rules rather than only dependency-derived inventory.
- Repeated locations of the same rule, path, algorithm and agility state merge into one stable finding with multiple locations. This removes duplicate stable IDs without hiding distinct occurrences.
- Semgrep rule crate metadata can connect source findings to Cargo.lock evidence.
- CBOM output emits one library component per crate/version instead of one per cryptographic capability.

## Reproduction caveat

The `/tmp` scan outputs are ephemeral. To reproduce, clone the target at the pinned commit, copy the policy above into a file, and run the command at the top of this report from the shorline repository.
