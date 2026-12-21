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

## Second-repository validation: ruma and tough

Date: 2026-12-19. Scanner: shorline 0.4.0. Targets: shallow clones of `ruma/ruma` at `e983c748b78371405c63dee90dabaec8f19c1037` (866 `.rs` files) and `awslabs/tough` at `a2728e8596b9498acbd8cfe0ad7bceefc717eccf` (76 `.rs` files), scanned read-only with `--include-info` and no policy file. Both findings lists were reviewed by hand.

| | ruma | tough |
|---|---|---|
| Exit code | 2 (1 after pruning, see below) | 1 |
| Findings | 16 | 29 |
| Gating findings | 1 | 2 |

ruma cannot be scanned as is. Semgrep 1.177.0 reports `PartialParsing` on 15 files in `ruma-client-api` and `ruma-events`. All of them put `#[cfg(...)]` attributes on fields in struct patterns or destructuring, which is valid Rust. SHL-15.1 makes incomplete analysis an operational failure, so the scan exits 2. None of the 15 files calls a cryptographic primitive. The results below come from a scratch copy with those 15 files removed.

Every gating finding on both targets is a private key committed as a test fixture: `crates/ruma-signatures/tests/it/keys/ed25519.der`, and `tough/tests/data/snakeoil.pem` and `snakeoil_2.pem`. Test-path scoping applies to Semgrep matches but not to D5 artifact findings, so these keys gate at high severity.

ruma, signature findings:

- Q6, 4 findings covering 5 sites, all true. `XMatrix::sign_http_request` (`ruma-federation-api/src/authentication.rs:259`) signs method, URI, origin, destination and body with no timestamp, so a captured request signature never expires. `sign_json` and `hash_and_sign_event` (`ruma-signatures/src/sign.rs:236`, with `sign.rs:306` folded in as evidence) sign event JSON that is meant to stay verifiable. `Ed25519KeyPair::sign` (`ed25519.rs:170`) and the Ed25519 verifier (`ed25519.rs:240`) are the primitives under both.
- No cross-file findings. Inside the repository, `sign_json` and `verify_json` are called only from tests and doc comments; the callers are homeservers outside it. Verification also goes through the `Verifier` trait (`verifier_from_algorithm` returns `impl Verifier`), and SHL-7.4 leaves trait dispatch out of the model. So `XMatrix::verify_http_request` is not reported, although the primitive it reaches is. Server keys carry `valid_until_ts`, but ruma never checks it, which leaves that check to the consuming server.
- A4 at `ruma-signatures/src/sign.rs:340`, false. The `Signature` struct has no algorithm field, but its `key_id` has the form `ed25519:<name>`, `Signature::algorithm()` parses it, and verification selects the verifier from that algorithm.

tough, signature findings:

- Direct Q6, 3 findings, all true: the Ed25519 signer (`tough/src/sign.rs:162`), `SignedRole::new` (`editor/signed.rs:91`), and `verify_role` (`schema/verify.rs:38`). TUF verifies intermediate root files in a rotation chain without checking their expiry, so root signatures are long-lived, and these paths handle root.
- Cross-file Q6, 8 findings, 1 true. `tuftool/src/root.rs:348` signs `root.json`, which is true. The other 7 sign targets, snapshot or timestamp metadata through `RepositoryEditor::sign`, `TargetsEditor::create_signed` and `SignedRole::new`, called from `editor/mod.rs:195`, `editor/targets.rs:564`, and in `tuftool/src/` the files `add_role.rs:228`, `create.rs:118`, `transfer_metadata.rs:135`, `update.rs:185` and `update_targets.rs:109`. That metadata carries `expires`, and the client rejects it once expired (`check_expired` in `tough/src/lib.rs`), but the check runs in the caller after `verify_role`, which SHL-7.4 does not credit, and the signing side cannot see it.
- Verify-side recall gap: `verify_role` is called as `root.signed.verify_role(...)` in `lib.rs` and `cache.rs`. A receiver reached through a field access is not typed (SHL-7.4), so these callers get no cross-file finding. The direct finding at `schema/verify.rs:38` still reports the verify site.
- A4 at `tough/src/schema/mod.rs:112`, false. The `Signature` struct holds only `keyid` and `sig`, but the key it names in `root.json` carries its own `keytype` and `scheme`, so the algorithm is bound to the key record.

Precision across both targets: direct Q6 7 of 7, cross-file Q6 1 of 8, A4 0 of 2, gating artifact findings 0 of 3. With Twigpine, cross-file Q6 stands at 14 of 40. The false cross-file results again share one cause: freshness enforced outside the function that calls the wrapper. tough also shows the per-call-site cost again: one wrapper produced 8 findings.

Rescan after test-scoped artifacts and policy excludes (same commits, same flags). tough exits 0 with the same 29 finding IDs and no gating findings; the two `snakeoil` keys now carry scope `test`. The unpruned ruma checkout, with a policy file excluding the 15 unparseable files until 2027-06-30, exits 0 with the same 16 finding IDs as the pruned scan, reports the 15 tolerated Semgrep errors in `excluded_errors`, and has no gating findings; `ed25519.der` now carries scope `test`. Twigpine at `5ffe635` keeps its 138 finding IDs and 6 gating findings unchanged.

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

## Cross-file Q6 freshness and verifier linkage

Date: 2026-12-21. Scanner: shorline 0.4.1 plus helper-freshness credit, sign-side verifier linkage and the review fixes. Targets: `twigpine-node` at `5ffe635` (read-only archive), `awslabs/tough` at `a2728e8596b9498acbd8cfe0ad7bceefc717eccf`, `ruma/ruma` at `e983c748b78371405c63dee90dabaec8f19c1037` with the 15-file exclude policy from the previous section. Scanned read-only with `--include-info`.

Twigpine: 49 cross-file call-site locations moved from Q6 to Q7, all of them HTTP request signing through `http_sig::sign_request` or the helper case at `auth/mod.rs:434`. Per file the moved locations are `api/repos.rs` 1, `auth/mod.rs` 1, `cert.rs` 1, `clone.rs` 3, `http.rs` 3, `ipfs_cmd.rs` 2, `lib.rs` 1, `main.rs` 2, `mcp.rs` 11, `model.rs` 3, `node.rs` 1, `pr.rs` 6, `protect.rs` 1, `repo.rs` 7, `star.rs` 1, `sync.rs` 1, `task.rs` 2, `visibility.rs` 1, `webhook.rs` 1. Four of them sit outside the hand-reviewed site list: `git-remote-twigpine/src/main.rs:761`, `twigpine-cli/src/cert.rs:459`, `twigpine-node/src/api/repos.rs:2855` and `twigpine-node/src/sync.rs:1175`; all four are HTTP request signing callers of the same signer.

The 13 true positives from the Phase 2c hand review all stay Q6, checked site by site, as do the out-of-scope false positives `api/register.rs:45`, `api/repos.rs:306` and `p2p/mod.rs:521`. Gating stays at 6 findings with identical IDs, and every non-cross-file finding is unchanged. Cross-file Q6 precision on Twigpine is 13 of 16 hand-reviewed sites; across the three repos it is 14 true of 24.

tough: identical before and after, 29 findings, same IDs, classes and gating, exit 0; the 7 TUF sign-side false positives stay Q6. ruma: identical before and after, 16 findings, exit 0, no cross-file findings either way.

Finding count: the Twigpine total moves from 138 to 144. Per-file merged findings that contain both a Q6 event and a moved Q7 event split into two findings, because the stable ID includes the rule ID and the rule ID changes with the class. This is the expected split of merged findings, not new detections; the union of distinct call sites is unchanged.

Wall clock, run back to back on the same machine: Twigpine scans in 50.3 s with shorline 0.4.1 and 48.6 s with these changes. The helper-credit scan cost is bounded: five callers with 200 statement pairs before the verify call scan in 1.8 s, 400 in 5.9 s and 800 in 19.0 s, and the delimiter-pair and brace-owner structures are computed once per function.

Known limit: sign-side linkage only sees verifiers in the scanned code. A long-lived signer that builds its bytes with the same non-generic function as a fresh in-repo verifier, while the signer's real verifier lives in another repository, would be classified Q7. Generic byte builders and verifiers that build bytes from an object other than the one they checked do not link. None of the three targets has this shape.
