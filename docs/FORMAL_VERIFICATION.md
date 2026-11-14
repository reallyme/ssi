# Formal verification

SSI uses the [Kani Rust Verifier](https://model-checking.github.io/kani/) to
check security invariants against production Rust. The harnesses compile under
`cfg(kani)` and exercise the production credential, presentation, trust,
and status evaluators.

## Verified properties

| Area | Property | Proof scope |
| --- | --- | --- |
| [Credential decisions](../crates/credential/src/commands/proof_tests.rs) | An allow decision requires an authenticated issuer signature and all applicable mandatory checks to pass. A mandatory failure denies, including when the signature passes. | All outcome and mandatory-flag combinations in reports of 0–22 checks. |
| [Presentation decisions](../crates/presentation/api/src/commands/decision/proof_tests.rs) | A retained failure denies. A mandatory skipped or indeterminate check prevents allow. Explicitly requested issuer trust remains mandatory even with a passing signature. | All outcome and mandatory-flag combinations in reports of 0–15 checks. The requested-trust harness exercises the production filter on signature, credential status, and issuer trust. |
| [Presentation evidence](../crates/presentation/api/src/commands/decision/evidence_proof_tests.rs) | A negative issuer or wallet trust fact, revocation, or suspension still denies when the caller selects only the signature for the report. Missing required evidence prevents allow. | All status-fact flags, optional evidence, and selection of the evidence check or the signature check. The harnesses exercise check construction, report filtering, and the final decision. |
| [Direct trust and path status](../crates/trust/core/src/evaluate/proof_tests.rs) | Direct trust requires exact certificate bytes, purpose, policy, source, and snapshot. For an authenticated candidate path, required status must be good and revocation or suspension takes precedence over indeterminate evidence. | Direct trust covers one- and two-byte symbolic certificate identities, all purpose and policy values, and full-width source and snapshot identifiers. Status proofs cover position selection up to the supported chain limit, each position’s policy and typed source outcome, and each step that combines an outcome with the accumulated decision. |
| [Certificate revocation](../crates/revocation/src/composite/proof_tests.rs) | A positive OCSP result cannot mask a later revoked or suspended CRL result. Success requires a positive result from an enabled source, and evidence errors propagate according to the configured fallback policy. | Both source slots, all typed outcomes and modes, source availability and enablement, and full-width evaluation times. Source doubles also check forwarding of certificate, time, and OCSP policy. |
| [Status-list freshness](../crates/status/src/token_status_list/check_freshness/proof_tests.rs) | Future issuance, expiration, and stale or overflowing deadlines fail closed. | Full-width `u64` times, optional token expiration, optional TTL, and local age limits through the token freshness check. |
| [SD-JWT disclosure dependencies](../crates/envelopes/sd_jwt/src/present/resolve_disclosure_dependencies/proof_tests.rs) | The resolver consumes every supplied disclosure through an issuer-rooted reference or rejects. It retries a child presented before its parent and propagates duplicate-registration errors. | The production retry loop is checked against a two-disclosure reference graph with symbolic digest identities and edges. The harness supplies digest lookup and nested registration. Native tests exercise real hashing and reconstruction, including missing parents and changes to salts, names, and values. |
| [SD-JWT envelope retry passes](../crates/envelopes/sd_jwt/src/present/resolve_disclosure_dependencies/proof_tests.rs) and [credential retry passes](../crates/credential/vc/ietf-sd-jwt/src/process_disclosures/resolve_disclosure_dependencies/proof_tests.rs) | A retry requires at least one previously pending disclosure to be accepted. A pass completes when every disclosure is accepted and rejects when pending entries remain without progress. | Each production pass is checked across four symbolic slot states and acceptance decisions. A four-link chain also checks the production loops for exact attempt counts and immediate rejection on the first stalled pass. The harnesses model digest reachability. |
| [SD-JWT retry work](../crates/envelopes/sd_jwt/src/present/resolve_disclosure_dependencies/proof_tests.rs) and [credential retry work](../crates/credential/vc/ietf-sd-jwt/src/process_disclosures/resolve_disclosure_dependencies/proof_tests.rs) | At most 256 passes and 65,536 disclosure slot visits per verifier. The credential verifier can also read up to 65,536 acceptance flags in its completion checks. | Kani checks the production pass schedule for every input width and scan position. The bound charges a full-width scan for each scheduled pass. The earlier pass proofs and signed tests exercise when the scan completes, retries, or rejects. |
| [SD-JWT authenticated-digest queue](../crates/envelopes/sd_jwt/src/present/schedule_authenticated_disclosures/proof_tests.rs) | A matched slot is enqueued at most once. A child discovered by an authenticated parent is assigned the same pass and position at which bounded retries would next attempt it. | Kani checks the prototype's scheduling transition with three symbolic slots and three observations, and checks priority arithmetic at full-width indices and pass numbers. Native tests exercise the heap with signed presentations. |
| [Envelope queue order](../crates/envelopes/sd_jwt/src/present/schedule_authenticated_disclosures/order_proof_tests.rs) and [credential queue order](../crates/credential/vc/ietf-sd-jwt/src/process_disclosures/digest_queue_order_proof_tests.rs) | The queue and retries validate the same disclosures in the same order, including the first failing disclosure, and return the same typed outcome. | Each harness varies all forward edges of a four-node DAG, issuer roots, scan-rank permutations, and one optional malformed disclosure. It runs the production retry loop and prototype ready-drain and priority code with a finite minimum-priority frontier and modeled commitment registration. Signed tests exercise the native heaps and verifiers. |
| [SD-JWT claim reconstruction and digest registration](../crates/credential/vc/ietf-sd-jwt/src/process_disclosures/reconstruction_proof_tests.rs) | The object resolver rejects disclosed names already present in the current object. The array resolver selects the original or committed JSON value, omits an unmatched slot, and rejects an object disclosure in an array slot. Digest registration rejects an empty digest or a duplicate reported by the set. | The harnesses call the production insertion guard and slot selector with symbolic claim-name collisions and a bounded JSON array element. They model membership and lookup. Native tests cover complete reconstruction, including array order, collisions with cleartext or other disclosures, and duplicate commitments across object and array placeholders and revealed parents. |
| [SD-JWT envelope reconstruction](../crates/envelopes/sd_jwt/src/present/select_reconstruction_claim/proof_tests.rs) | Structural metadata is only allowed in its designated position. Reconstruction rejects wrong disclosure kinds, existing claim names, and selective disclosure of a registered root claim. A leaf in a mixed object and array tree requires both authenticated ancestors. | Kani exercises the production placement checks, reconstruction selectors, and retry loop. The mixed-tree harness supplies three digest commitments and models lookup. A [signed reference-model test](../crates/envelopes/sd_jwt/tests/sd_jwt_tests/mixed_reconstruction_tests.rs) checks the actual envelope verifier for every subset and order of the three disclosures. |
| [SD-JWT envelope traversal](../crates/envelopes/sd_jwt/src/present/traversal_proof_tests.rs) and [credential traversal](../crates/credential/vc/ietf-sd-jwt/src/process_disclosures/traversal_proof_tests.rs) | Siblings and revealed values consume the same validation node budget. A revealed value inherits depth from its authenticated parent. A revealed subtree cannot reuse a digest from the issuer or another revealed subtree. | Kani composes the production budget transitions for a modeled sibling pair and up to two revealed values, checks reconstruction edges at full-width parent depths, and tests a two-entry merge into a modeled digest set. The signed corpus exercises the complete verifier paths. |
| [SD-JWT holder binding](../crates/envelopes/sd_jwt/src/verify/proof_tests.rs) | A holder-bound credential cannot take the bearer path. Both verification entry points require issuer confirmation and complete holder inputs. | All combinations of confirmation, KB-JWT availability, and verifier intent or binding policy in the envelope and [RFC 9901 credential](../crates/credential/vc/ietf-sd-jwt/src/rfc9901/proof_tests.rs) verifiers. |
| [SD-JWT key, transaction, and time checks](../crates/envelopes/sd_jwt/src/holder_binding/proof_tests.rs) | Verification requires both issuer-confirmed key representations, the expected nonce and presentation hash, and a representable freshness deadline. The credential verifier independently checks audience and both issuance-time boundaries. | Symbolic 32-byte key material, short comparison inputs for authenticated transaction claims, and full-width `u64` timestamps. JOSE verifies signatures and the envelope verifier's audience and future-issuance conditions. |

The aggregation proofs take check outcomes and mandatory flags as inputs. The
presentation evidence proofs start from caller-provided facts. The
certificate-status proofs take typed source outcomes, and the freshness
proof takes the authenticated timestamps. The SD-JWT proofs assume
authenticated JWT claims and correct hash primitives. Arbitrarily deep
reconstruction, certificate path construction, signature verification,
network retrieval, and protocol session state require their own evidence
and validation.

The report bounds match the maximum number of checks the current commands
construct before filtering. When a command adds a check, update its report
bound and unwind setting together. Kani checks unwinding and each harness has
reachability goals for representative success and rejection cases.

## Run the proofs

Install [Kani 0.68.0](https://model-checking.github.io/kani/install-guide.html)
from the repository root using a checkout that resolves the workspace lockfile.

```sh
cargo install --locked kani-verifier --version '=0.68.0'
cargo kani setup
cargo fetch --locked
cargo kani --package reallyme-credential --lib --no-default-features
cargo kani --package reallyme-vp-api --lib --no-default-features
cargo kani --package reallyme-trust-core --lib --no-default-features
cargo kani --package reallyme-revocation --lib --no-default-features
cargo kani --package reallyme-credential-status --lib --no-default-features --features native
cargo kani --package reallyme-sd-jwt --lib --no-default-features --features native
cargo kani --package identity-vc-ietf-sd-jwt --lib --no-default-features --features native
```

The [Formal verification workflow](../.github/workflows/formal-verification.yml)
runs on manual dispatch. It records the Kani results and requires every
expected harness to pass and every coverage goal to be reachable.

## Signed SD-JWT reconstruction corpus

The [differential tests](../crates/credential/vc/ietf-sd-jwt/tests/signed_reconstruction_parity_tests.rs)
feed the same issuer JWT and encoded disclosures to the RFC 9901 credential
and compact envelope verifiers. Expected claims and exact error variants
are asserted for both entry points.

| Boundary | Credential verifier | Envelope verifier |
| --- | --- | --- |
| Claim depth | Fixed limit of 32 | Defaults to 64, can be set to 32, and clamps to 128. |
| Visited nodes | Fixed limit of 16,384 | Defaults to 16,384 and clamps to 131,072. |
| Presented disclosures | 256, with `InvalidCompactFormat` above the limit | 256, with `TooManyDisclosures` above the limit. |
| Duplicate commitments across siblings | `InvalidSdClaim` | `DuplicateDigest`. |

The corpus exercises the value below each numeric limit, the limit itself,
and the first value above it. Depth fixtures include a leaf whose depth
comes from joining an issuer tree and a disclosed subtree. Node fixtures
cover the cumulative validation budget even when the reconstructed claims
fit. A duplicate in two disclosed siblings is rejected in either disclosure
order, even if the shared leaf remains hidden.

The [dependency corpus](../crates/credential/vc/ietf-sd-jwt/tests/signed_reconstruction_parity/dependency_tests.rs)
uses a 16-disclosure chain through alternating objects and arrays. Both
verifiers reconstruct every valid prefix identically in ancestor-first,
descendant-first, and interleaved presentation order. Omitting any
ancestor while supplying its descendants yields `DisclosureDigestMismatch`
in the credential verifier and `UnmatchedDisclosure` in the envelope
verifier. The fixture also makes the credential verifier's digest sort
visit children before their parents.

The [wide signed corpus](../crates/credential/vc/ietf-sd-jwt/tests/signed_reconstruction_parity/wide_dependency_tests.rs)
presents 255 and 256 disclosures across eight reachable branches and one
branch with an omitted parent. The verifiers reject the two leaves under
that parent after processing the reachable branches. Restoring the parent
while keeping the presentation size constant reconstructs the expected
claims.

## Authenticated-digest queue prototype

The envelope verifier's test-only [queue](../crates/envelopes/sd_jwt/src/present/schedule_authenticated_disclosures_tests.rs)
seeds entries from issuer-authenticated commitments. It adds children
only after validating their parent's value and registering its unique
commitments. It orders work by retry pass and presentation position so
independent failures surface in the same order as in bounded retries.
The public envelope and credential verifiers use bounded retries.

The [differential tests](../crates/envelopes/sd_jwt/src/verify/queue_parity_tests.rs)
compare the full signed envelope verification results for reordered
mixed claims, missing parents, duplicate disclosures, claim collisions,
and node exhaustion. A competing-failure case checks that reserved
claim placement and duplicate commitment errors retain their precedence.
The corpus also checks a signed graph at the 256-disclosure cap.

```sh
cargo test --locked -p reallyme-sd-jwt --no-default-features --features native --lib queue_parity_tests
```

The credential [queue](../crates/credential/vc/ietf-sd-jwt/src/process_disclosures/digest_queue_tests.rs)
uses the digest index's lexical rank as the position within a pass. It
reuses the verifier's issuer authentication, disclosure validation, and
claim reconstruction. [Signed tests](../crates/credential/vc/ietf-sd-jwt/src/rfc9901/credential_queue_tests.rs)
generate all six rankings of a parent, its malformed child, and a sibling
with a duplicate commitment. Both strategies return the same first typed
error for both presentation orders in each graph.

| Signed credential fixture | Supplied disclosures | Retry slot visits | Heap pushes | Heap pops |
| --- | ---: | ---: | ---: | ---: |
| Eight reachable branches | 256 | 512 | 256 | 256 |
| Wide graph with one omitted parent | 255 | 765 | 224 | 224 |
| Reverse digest-order chain | 16 | 256 | 16 | 16 |

Retry counts include visits to already accepted digest-index rows. They
exclude the separate scan of acceptance flags. Heap counts record successful
push and pop calls. The counts exclude heap comparisons, digest lookup,
and allocation. Each row gives the same counts in both wire orders.

```sh
cargo test --locked -p identity-vc-ietf-sd-jwt --no-default-features --features native --lib credential_queue_tests
```

```sh
cargo test --locked -p identity-vc-ietf-sd-jwt --no-default-features --features native --test signed_reconstruction_parity_tests
```

### End-to-end verification benchmarks

The [envelope benchmark](../crates/envelopes/sd_jwt/src/verify/queue_benchmark_tests.rs)
and [credential benchmark](../crates/credential/vc/ietf-sd-jwt/src/rfc9901/queue_benchmark_tests.rs)
compare the signed input through the verifier entry point, including
issuer signature verification, disclosure processing, and destruction of the
result. Each verifier uses the same input bytes for both strategies.
Key generation, signing, and construction of the input are outside the
measurement. The credential benchmark uses the queue without heap event
counting.

Timing uses the system allocator and takes the median of 25 batch means,
with 64 verifications per batch, an initial warm-up, and alternating
strategy order. The allocation build runs separately and uses
[stats_alloc 0.1.10](https://docs.rs/stats_alloc/0.1.10/stats_alloc/)
to count allocation and reallocation requests on a single test thread.
Bytes count fresh allocations and positive reallocation growth, averaged
across 64 verifications. The measurement covers Rust allocator requests.

```sh
export CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
cargo test --locked --release -p reallyme-sd-jwt -p identity-vc-ietf-sd-jwt \
  --no-default-features --features native --lib benchmark_signed_disclosure_schedulers \
  -- --ignored --nocapture --test-threads=1
RUSTFLAGS="--cfg sd_jwt_benchmark_allocations" \
  cargo test --locked --release -p reallyme-sd-jwt -p identity-vc-ietf-sd-jwt \
  --no-default-features --features native --lib benchmark_signed_disclosure_schedulers \
  -- --ignored --nocapture --test-threads=1
```

Measured on an Apple M2 Max running macOS 27.0.1 with Rust 1.99.0 on
2026-11-15. Each latency column reports the median of three invocations.
The delta range compares the queue with retries within each invocation.
Allocation and reallocation counts and bytes are per verification,
reported as retries → queue.

| Verifier | Signed presentation | Latency (µs) | Queue latency delta range | Allocations + reallocations | Bytes requested |
| --- | --- | ---: | ---: | ---: | ---: |
| Envelope | Flat, 4 disclosures | 357 → 326 | -8.8% to +32.3% | 108 + 2 → 115 + 2 | 9,332 → 9,844 |
| Envelope | Reverse-order chain, 16 disclosures | 449 → 430 | -4.3% to +23.1% | 369 + 8 → 389 + 8 | 49,536 → 51,592 |
| Envelope | Wide, 256 disclosures | 1,011 → 1,210 | -1.0% to +24.9% | 3,950 + 71 → 4,210 + 74 | 567,545 → 600,065 |
| Envelope | Wide with an omitted parent, 255 disclosures | 761 → 750 | -17.1% to +7.2% | 3,534 + 43 → 3,793 + 46 | 493,180 → 525,640 |
| Credential | Flat, 4 disclosures | 205 → 227 | +0.4% to +10.8% | 85 + 0 → 86 + 0 | 6,905 → 7,029 |
| Credential | Reverse digest-order chain, 16 disclosures | 297 → 359 | -9.5% to +27.2% | 359 + 0 → 364 + 0 | 53,251 → 54,715 |
| Credential | Wide, 256 disclosures | 1,018 → 1,048 | -1.0% to +8.6% | 4,227 + 26 → 4,270 + 29 | 596,645 → 616,893 |
| Credential | Wide with an omitted parent, 255 disclosures | 936 → 1,047 | +7.6% to +73.6% | 2,301 + 23 → 2,344 + 26 | 321,930 → 342,147 |

The flat envelope retry median ranged from 151 µs to 1,550 µs across
invocations. The timing spread limits conclusions about small latency
differences. The queue requested 1.8% to 6.6% more bytes across the measured
cases. Keep bounded retries as the verifier default pending measurements
on an isolated runner and representative application traffic.

## Next proof targets

| Priority | Area | Method and proof obligation |
| --- | --- | --- |
| P0 | Credential evidence construction | Use Kani to check that each profile maps authentication, issuer trust, time, status, and required subject binding to the correct check and mandatory flag. |
| P0 | SD-JWT queue adoption | Extend the queue comparison to representative application traffic on native and Wasm targets. Compare latency tails and peak memory, then choose whether to keep bounded retries or introduce a single shared scheduler with an explicit rollout. |
| P0 | X.509 and trusted-list policy | Extend Kani coverage to configured root selection, candidate path construction, and the signature-to-status boundary. Model trusted service history and evaluation-time transitions in TLA+ once those state transitions are explicit in the implementation. |
| P0 | mdoc issuer and device authentication | Use Kani for digest namespace lookup, MSO device-key authorization, and the requirement that issuer authentication, device authentication, and session transcript checks each succeed where the profile requires them. Use conformance vectors for byte-level COSE structures. |
| P1 | Claim paths and presentation matching | Use bounded Kani proofs for canonical identity and requirement matching, with property tests for larger nested claim trees and disclosure sets. |
| P1 | DID verification relationships | Use Kani to check that a resolved method is bound to the intended document and is authorized for the requested relationship. |
