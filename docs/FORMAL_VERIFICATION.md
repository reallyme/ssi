# Formal verification

SSI uses the [Kani Rust Verifier](https://model-checking.github.io/kani/) to
check security invariants against production Rust. The harnesses compile under
`cfg(kani)` and exercise production credential, presentation, trust,
status, and OAuth policy. TLA+ models cover concurrent single-use operations
and replay retention under wall-clock adjustments.

## Verified properties

| Area | Property | Proof scope |
| --- | --- | --- |
| [Credential decisions](../crates/credential/src/commands/proof_tests.rs) | An allow decision requires an authenticated issuer signature and all applicable mandatory checks to pass. A mandatory failure denies, including when the signature passes. | All outcome and mandatory-flag combinations in reports of 0–22 checks. |
| [Presentation decisions](../crates/presentation/api/src/commands/decision/proof_tests.rs) | A retained failure denies. A mandatory skipped or indeterminate check prevents allow. Explicitly requested issuer trust remains mandatory even with a passing signature. | All outcome and mandatory-flag combinations in reports of 0–15 checks. The requested-trust harness exercises the production filter on signature, credential status, and issuer trust. |
| [Presentation evidence](../crates/presentation/api/src/commands/decision/evidence_proof_tests.rs) | A negative issuer or wallet trust fact, revocation, or suspension still denies when the caller selects only the signature for the report. Missing required evidence prevents allow. | All status-fact flags, optional evidence, and selection of the evidence check or the signature check. The harnesses exercise check construction, report filtering, and the final decision. |
| [Direct trust and path status](../crates/trust/core/src/evaluate/proof_tests.rs) | Direct trust requires exact certificate bytes, purpose, policy, source, and snapshot. For an authenticated candidate path, required status must be good and revocation or suspension takes precedence over indeterminate evidence. | Direct trust covers one- and two-byte symbolic certificate identities, all purpose and policy values, and full-width source and snapshot identifiers. Status proofs cover position selection up to the supported chain limit, each position’s policy and typed source outcome, and each step that combines an outcome with the accumulated decision. |
| [Certificate revocation](../crates/revocation/src/composite/proof_tests.rs) | A positive OCSP result cannot mask a later revoked or suspended CRL result. Success requires a positive result from an enabled source, and evidence errors propagate according to the configured fallback policy. | Both source slots, all typed outcomes and modes, source availability and enablement, and full-width evaluation times. Source doubles also check forwarding of certificate, time, and OCSP policy. |
| [Status-list freshness](../crates/status/src/token_status_list/check_freshness/proof_tests.rs) | Future issuance, expiration, and stale or overflowing deadlines fail closed. | Full-width `u64` times, optional token expiration, optional TTL, and local age limits through the token freshness check. |
| [Credential evidence and requested checks](../crates/credential/src/commands/evidence_proof_tests.rs) | A passing issuer signature still leaves missing mandatory holder, status, trust, and policy evidence indeterminate. Failed evidence or an invalid time window denies. Report filtering retains mandatory rows and promotes explicitly requested skipped rows to indeterminate. | Production check construction, local policy mapping, filtering, and decision functions. The filtering harness checks one symbolic row alongside a passing signature. The time proof checks full-width signed timestamps. The status proof supplies typed verification outcomes and checks invalid-time forwarding. |
| [Credential status binding](../crates/credential/src/verify/status_binding_proof_tests.rs) and [status-list entries](../crates/status/src/verify/entry_proof_tests.rs) | The selected list must match the pointer, purpose, and issuer. Its signer is checked after authentication and the signed index is forwarded unchanged. A set bit yields the corresponding revoked or suspended result. | Symbolic 32-byte list identifiers, full-width index, modeled authentication and signer retrieval, and all entry values in a two-byte signed list. |
| [X.509 candidates and authentication](../crates/trust/core/src/evaluate/proof_tests.rs) | Candidate materialization preserves the chosen intermediate and configured anchor. A certificate with the same distinguished name and different DER is rejected as an anchor. Signature failure or unavailable authentication prevents status evaluation. | Symbolic path nodes and intermediate indices exercise the production materializer. Symbolic signature backend outcomes exercise the status gate. |
| [Trusted-list service history](../crates/trust/api/src/authorize_proof_tests.rs) | The newest service state effective at the evaluation time governs. A newer withdrawal supersedes an older grant from the exact start boundary. | One current and two historical rows, both history orders, and symbolic seconds and fractions against production time selection. |
| [X.509 path search budget](../crates/trust/core/src/evaluate/proof_tests.rs) | Each recursive visit, including a dead end, consumes one of 4,096 steps shared across configured anchors. The counter cannot advance once the cap is reached. | Full-width counter values and consecutive charges through the production step guard. Native tests exercise work exhaustion and an exact 64-candidate cap with and without an unsearched anchor. |
| [Wallet attestation evidence freshness](../crates/oauth/src/attestation_trust_receipt/freshness/proof_tests.rs) | Trust evidence expires at the earlier of the receipt deadline and evaluation time plus the permitted age. A future evaluation, invalid age policy, stale deadline, or overflow returns a distinct typed failure. | Full-width signed times and age limits checked against a widened elapsed-time specification, including equality at both inclusive deadlines. |
| [Protobuf credential status and time](../crates/credential/src/proto/proof_tests.rs) | The adapter preserves the signed list identity, index, and status purpose. An unknown or unspecified purpose or wrong digest length is rejected. Fractional timestamps are rejected before whole-second conversion. | Symbolic 32-byte digests, wrong lengths through 33 checked in the production digest converter, all wire purpose values, full-width indices and timestamps, and both validity fields. |
| [mdoc authentication and claim authorization](../crates/envelopes/mdoc/src/verify/proof_tests.rs) | Device verification uses the MSO key and exact transcript after issuer authentication and time validation. Authorization requires a matching namespace or element grant. Issuer item digests remain scoped to their namespace and identifier. | Modeled issuer and device verifier results at the production boundary, bounded namespace maps, and symbolic digest bytes. Existing signed device-response tests check actual CBOR and COSE. |
| [Claim paths](../crates/claims/src/paths/proof_tests.rs) and [presentation requirements](../crates/presentation/policy/src/evaluate/requirement_proof_tests.rs) | A numeric object field cannot select an array index or vice versa. A presentation satisfies a requirement only through the exact claim path, disclosure mode, and authenticated operand. | Kani checks the production selector with modeled field and index lookup, and exercises modeled registry outcomes and full-width numeric thresholds. Rust tests exercise mixed paths at every supported depth. |
| [DID assertion-method authorization](../crates/envelopes/data_integrity/src/suites/es256_jws_cid_2025/source/verify_proof_tests.rs) | A did:me proof uses the exact method in the document being verified and requires that method in its assertion relationship. | The production Data Integrity key selector checks both membership and lookup with symbolic matching and unrelated method identifiers. |
| [SD-JWT disclosure dependencies](../crates/envelopes/sd_jwt/src/present/resolve_disclosure_dependencies/proof_tests.rs) | The resolver consumes every supplied disclosure through an issuer-rooted reference or rejects. It retries a child presented before its parent and propagates duplicate-registration errors. | The production retry loop is checked against a two-disclosure reference graph with symbolic digest identities and edges. The harness supplies digest lookup and nested registration. Native tests exercise real hashing and reconstruction, including missing parents and changes to salts, names, and values. |
| [SD-JWT envelope retry passes](../crates/envelopes/sd_jwt/src/present/resolve_disclosure_dependencies/proof_tests.rs) and [credential retry passes](../crates/credential/vc/ietf-sd-jwt/src/process_disclosures/resolve_disclosure_dependencies/proof_tests.rs) | A retry requires at least one previously pending disclosure to be accepted. A pass completes when every disclosure is accepted and rejects when pending entries remain without progress. | Each production pass is checked across four symbolic slot states and acceptance decisions. A four-link chain also checks the production loops for exact attempt counts and immediate rejection on the first stalled pass. The harnesses model digest reachability. |
| [SD-JWT retry work](../crates/envelopes/sd_jwt/src/present/resolve_disclosure_dependencies/proof_tests.rs) and [credential retry work](../crates/credential/vc/ietf-sd-jwt/src/process_disclosures/resolve_disclosure_dependencies/proof_tests.rs) | At most 256 passes and 65,536 disclosure slot visits per verifier. The credential verifier can also read up to 65,536 acceptance flags in its completion checks. | Kani checks the production pass schedule for every input width and scan position. The bound charges a full-width scan for each scheduled pass. The earlier pass proofs and signed tests exercise when the scan completes, retries, or rejects. |
| [Envelope dependency depth](../crates/envelopes/sd_jwt/src/present/resolve_disclosure_dependencies/depth_proof_tests.rs) and [credential dependency depth](../crates/credential/vc/ietf-sd-jwt/src/process_disclosures/resolve_disclosure_dependencies/depth_proof_tests.rs) | Each completed scan accepts every still-pending reachable disclosure whose authenticated dependency depth is at most the scan number. An unreachable disclosure causes at most one additional scan. | The same scan loops used by verification check every modeled rooted forest and scan permutation of four disclosures, including branching, a reverse chain, and a final stalled scan. The general argument below applies to any supported disclosure count. |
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
authenticated JWT claims and correct hash primitives. Signed conformance
vectors exercise byte encodings and cryptographic backends.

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
cargo kani --package reallyme-credential --lib --no-default-features --features proto
cargo kani --package reallyme-openid-oauth --lib --no-default-features
cargo kani --package reallyme-vp-api --lib --no-default-features
cargo kani --package reallyme-trust-core --lib --no-default-features
cargo kani --package reallyme-revocation --lib --no-default-features
cargo kani --package reallyme-credential-status --lib --no-default-features --features native
cargo kani --package reallyme-mdoc --lib --no-default-features --features native
cargo kani --package reallyme-credential-claims --lib --no-default-features
cargo kani --package reallyme-vp-policy --lib --no-default-features
cargo kani --package reallyme-data-integrity --lib --no-default-features
cargo kani --package identity-credential-trust-api --lib --no-default-features
cargo kani --package reallyme-sd-jwt --lib --no-default-features --features native
cargo kani --package identity-vc-ietf-sd-jwt --lib --no-default-features --features native
```

The [Formal verification workflow](../.github/workflows/formal-verification.yml)
runs as a required CI lane when proof inputs change and on manual dispatch of
**CI**. It records the Kani results and requires every expected harness to
pass and every coverage goal to be reachable.

### Verification time limits

The workflow gives each Kani harness six minutes, each package proof command
20 minutes including compilation, and each job 30 minutes including setup.
A failed or timed-out proof fails its job. The artifact includes the console
log and any JSON results Kani produced. The console log distinguishes a
solver timeout from the package command reaching its deadline. A TLC process
has two minutes within its five-minute job and writes its own console log.

The largest recorded local Kani harness took about 153 seconds. The earlier
credential package run took about ten minutes including compilation and
build-lock wait. The replay model explored about 361,000 distinct states in
35 seconds locally. Hosted runner timings need a separate baseline. If a
proof routinely approaches its deadline, review the reported harness duration
and reduce irrelevant symbolic work while retaining coverage goals and the
intended production bound.

## Single-use store models

The [TLA+ specification](../conformance/formal/single-use/SingleUse.tla) gives two
consumers one issuance of the same opaque value in each of two namespaces.
An operation prunes and consumes under the same logical lock. TLC explores
wall-clock changes, monotonic time, explicit pruning, and both callers'
choices. The model checks that an issuance succeeds at most once, can be
consumed only before both deadlines, and stays absent after pruning even if
the wall clock moves backward. The model covers in-memory consumption of
already-issued values. The [Rust tests](../crates/single-use/tests/single_use_tests.rs)
exercise the lock and replay namespace isolation and clock rollback traces.

The [replay window model](../conformance/formal/single-use/ReplayWindow.tla)
explores repeated use of the same key in the DPoP and wallet-attestation
namespaces. It models the monotonic sweep followed by the absolute sweep,
including deadline deferral when one clock is ahead of the other. A recorded
key stays live until both current deadlines are reached. A replacement can occur only
after that sweep would remove the old record. An insertion changes only its
own namespace beyond any pruning. The model uses wall and monotonic samples
from zero through four and a two-tick lifetime. Production tests replay a
clock-jump trace and race two callers against the same namespace.

Run [TLC 1.7.4](https://github.com/tlaplus/tlaplus/releases/tag/v1.7.4)
from the repository root with its verified release JAR.

```sh
java -Xmx512m -XX:+UseParallelGC -cp /path/to/tla2tools.jar tlc2.TLC \
  -workers 1 -metadir /path/to/temporary-state-dir \
  -config conformance/formal/single-use/SingleUse.cfg conformance/formal/single-use/SingleUse.tla

java -Xmx512m -XX:+UseParallelGC -cp /path/to/tla2tools.jar tlc2.TLC \
  -workers 1 -metadir /path/to/temporary-replay-state-dir \
  -config conformance/formal/single-use/ReplayWindow.cfg conformance/formal/single-use/ReplayWindow.tla
```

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

## SD-JWT retry bound by authenticated dependency depth

A disclosure directly committed by the issuer has dependency depth one.
A disclosure committed by a revealed value has depth one greater than the
disclosure that revealed it. Both `_sd` object entries and array placeholders
register commitments through the same acceptance step. Duplicate registration
aborts, so every successfully registered commitment has a unique source.
Disclosures without a path from an issuer commitment cannot be accepted.

Let `N` be the supplied disclosure count and `H` the greatest authenticated
dependency depth in the reachable supplied set, with `H = 0` for an empty set.
After scan `k` completes, every reachable disclosure of depth at most `k`
has been accepted. For the first scan, issuer commitments are ready before
the scan starts. For scan `k + 1`, every parent of a depth-`k + 1` disclosure
was accepted by the previous scan, so the child's slot is ready when
visited. A scan can also accept deeper disclosures whose parents appear
earlier in the same scan. Once all reachable slots have been consumed,
remaining unreachable slots cause a single no-progress rejection. An
earlier validation error ends the current scan immediately.

| Outcome | Maximum number of scans |
| --- | --- |
| Every supplied disclosure is reachable | `max(1, H)` |
| Some supplied disclosures are unreachable | `H + 1` |

The existing `max(1, N)` schedule caps both bounds. Multiplying the scan
bound by `N` bounds retry slot visits and separately bounds credential
completion-flag reads. A depth-three forest with unreachable slots therefore
takes at most four scans even at 256 disclosures.

The dependency bound describes the acceptance loop. Issuer-rooted JSON
depth is checked later, during reconstruction. An encoded subtree begins
its own depth count when validated for commitment registration. Consequently
a graph that will fail reconstruction may still authenticate more disclosure
hops than the configured JSON-depth limit. The [signed mixed-chain
regression](../crates/credential/vc/ietf-sd-jwt/tests/signed_reconstruction_parity/dependency_tests.rs)
checks both outcomes. With all commitments reachable, both verifiers return
their reconstruction depth error. Adding one unrooted disclosure makes
acceptance return its typed stall error first.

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
cases.

### Isolated native and Wasm verification

The [runner](../scripts/benchmark_sd_jwt_queue.py) generates a signed Ed25519
corpus on the native runner and passes the same compact bytes to both
schedulers in both runtimes for each verifier. The issuer-signed bearer
presentations cover two flat sets, a reverse-order chain, two wide graphs,
and a wide graph whose omitted parent leaves 31 disclosures unreachable.
Each timed call checks success or the expected typed error. The envelope
verifier accepts compact input and parses it inside the timed call. The
credential verifier accepts a parsed artifact, which the harness constructs
before timing. Timing starts after fixture signing and process startup.

Each observation comes from a fresh, network-disabled Linux container pinned
to one virtual CPU, with a 512 MiB memory limit. A run takes 256 warm-up
calls and 2,048 timed calls on a single test thread. Native uses a monotonic
clock and Wasm uses Node's monotonic performance clock. Reported latency is
the median of three per-process nearest-rank percentiles, with scheduler
order reversed on the second repetition. Each verifier reads its own
Linux RSS high-water mark from `/proc/self/status` immediately after the
timed loop. Peak RSS is the largest of those readings across the three
runs, including the test harness, runtime startup, and warm-up. Wasm
linear memory is reported separately as the high-water mark of the
module's memory through the timed loop.

Build the two test artifacts with the same Rust toolchain and release
settings. The native build runs on Linux in the same architecture as the
measurement images. The Wasm build can run on a separate host.

```sh
export CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
cargo +1.100.0 test --locked --release --no-default-features --features native \
  -p reallyme-sd-jwt -p identity-vc-ietf-sd-jwt --lib benchmark_isolated_scheduler \
  --no-run --message-format=json > native-artifacts.jsonl
cargo +1.100.0 test --locked --release --target wasm32-unknown-unknown \
  --no-default-features --features wasm -p reallyme-sd-jwt -p identity-vc-ietf-sd-jwt \
  --lib benchmark_isolated_scheduler --no-run --message-format=json > wasm-artifacts.jsonl
```

Use the `compiler-artifact` records with `profile.test` and an `executable`
to locate the artifacts. Copy `reallyme_sd_jwt` and
`identity_vc_ietf_sd_jwt` to the native artifact directory as `envelope`
and `credential`. Copy the corresponding Wasm artifacts to the Wasm
artifact directory as `envelope.wasm` and `credential.wasm`. With
`wasm-bindgen-test-runner` 0.2.130, Node, and Docker available on the
host, run the following. Both container images need Python 3. The Wasm
image also needs Node. Select a CPU from the Docker VM's allowed CPU set.

```sh
python3 scripts/benchmark_sd_jwt_queue.py \
  --native-dir /path/to/native-artifacts --wasm-dir /path/to/wasm-artifacts \
  --native-image rust:1.100.0-bookworm --node-image node:26-bookworm \
  --cpu 11 --repetitions 3 --output /path/to/sd-jwt-queue-results.json
```

Measured on 2026-11-15 in a shared arm64 Linux Docker VM with kernel
7.0.14-linuxkit, Rust 1.100.0, and Node 26.13.1. The matrix covers 144
fresh processes and 294,912 timed verifications. Values are reported as
retries → queue.

#### Native

| Verifier | Signed graph and disclosures | Compact bytes | p95 (µs) | p99 (µs) | Peak RSS (MiB) |
| --- | --- | ---: | ---: | ---: | ---: |
| Envelope | Flat, 4 | 701 | 164 → 171 | 190 → 201 | 2.70 → 2.70 |
| Envelope | Flat, 32 | 3,891 | 209 → 222 | 236 → 267 | 2.78 → 2.79 |
| Envelope | Reverse chain, 16 | 2,225 | 212 → 197 | 243 → 224 | 2.77 → 2.78 |
| Envelope | Wide, 128 | 15,177 | 385 → 382 | 422 → 411 | 3.03 → 3.03 |
| Envelope | Wide, 256 | 30,103 | 679 → 596 | 946 → 627 | 3.23 → 3.32 |
| Envelope | Stalled, 255 | 27,818 | 524 → 526 | 553 → 558 | 3.23 → 3.26 |
| Credential | Flat, 4 | 701 | 167 → 169 | 190 → 197 | 2.71 → 2.71 |
| Credential | Flat, 32 | 3,891 | 199 → 202 | 233 → 236 | 2.76 → 2.76 |
| Credential | Reverse chain, 16 | 2,225 | 188 → 205 | 219 → 338 | 2.76 → 2.77 |
| Credential | Wide, 128 | 15,177 | 367 → 384 | 411 → 426 | 3.05 → 3.13 |
| Credential | Wide, 256 | 30,103 | 677 → 740 | 1,553 → 930 | 3.36 → 3.41 |
| Credential | Stalled, 255 | 27,818 | 448 → 498 | 482 → 534 | 3.10 → 3.20 |

#### Wasm

| Verifier | Signed graph and disclosures | Compact bytes | p95 (µs) | p99 (µs) | Peak RSS (MiB) | Peak linear memory (MiB) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Envelope | Flat, 4 | 701 | 444 → 572 | 1,206 → 1,230 | 64.98 → 67.87 | 1.44 → 1.44 |
| Envelope | Flat, 32 | 3,891 | 500 → 528 | 1,002 → 1,049 | 65.34 → 66.32 | 1.44 → 1.44 |
| Envelope | Reverse chain, 16 | 2,225 | 466 → 529 | 1,061 → 1,069 | 66.11 → 64.91 | 1.44 → 1.44 |
| Envelope | Wide, 128 | 15,177 | 685 → 711 | 1,217 → 1,249 | 69.10 → 69.78 | 1.56 → 1.56 |
| Envelope | Wide, 256 | 30,103 | 1,264 → 1,000 | 1,794 → 1,596 | 70.02 → 69.59 | 1.75 → 1.75 |
| Envelope | Stalled, 255 | 27,818 | 1,154 → 910 | 1,882 → 1,909 | 68.40 → 70.54 | 1.69 → 1.69 |
| Credential | Flat, 4 | 701 | 421 → 575 | 1,195 → 1,323 | 68.21 → 66.45 | 1.44 → 1.44 |
| Credential | Flat, 32 | 3,891 | 462 → 470 | 972 → 1,053 | 64.37 → 66.77 | 1.44 → 1.44 |
| Credential | Reverse chain, 16 | 2,225 | 443 → 459 | 973 → 1,077 | 66.63 → 66.98 | 1.44 → 1.44 |
| Credential | Wide, 128 | 15,177 | 645 → 1,645 | 1,154 → 3,282 | 69.54 → 69.06 | 1.62 → 1.62 |
| Credential | Wide, 256 | 30,103 | 912 → 952 | 1,925 → 1,387 | 70.29 → 69.86 | 1.81 → 1.81 |
| Credential | Stalled, 255 | 27,818 | 778 → 928 | 1,428 → 1,410 | 69.46 → 69.96 | 1.69 → 1.69 |

The queue lowered median p95 in 5 of 24 comparisons and median p99 in
7 of 24. At 256 disclosures, it lowered median p99 in all four combinations
of verifier and runtime. Only the Wasm credential verifier repeated that
improvement in all three process pairs. The 128-disclosure Wasm credential
case had higher queue p99 in all three pairs. Peak linear memory was
identical between schedulers for every Wasm case. At 256 disclosures,
native peak RSS increased by 0.09 MiB for the envelope and 0.05 MiB for
the credential. Wasm peak RSS includes the Node runtime.

Keep bounded retries as the default pending holder-bound measurements on
a dedicated runner. The wallet corpus covers 128 and 256 disclosures in
named attribute groups. Each presentation has an Ed25519 issuer signature,
an issuer-confirmed holder key, and an Ed25519 KB-JWT binding the exact
presentation bytes to the verifier audience and nonce. The fixture tests
compare resolved claims under both schedulers and check rejection when
the KB-JWT is removed.

Build the artifacts as above on a reserved Linux runner and select the
wallet corpus. Keep other jobs off the runner while sampling. Ten fresh
processes per runtime, verifier, graph, and scheduler expose variation
across launches. Capture p95 and p99 per run, peak process RSS, and, for
Wasm, peak linear memory.

```sh
python3 scripts/benchmark_sd_jwt_queue.py \
  --native-dir /path/to/native-artifacts --wasm-dir /path/to/wasm-artifacts \
  --native-image rust:1.100.0-bookworm --node-image node:26-bookworm \
  --cpu 11 --corpus wallet --repetitions 10 --output /path/to/sd-jwt-wallet-results.json
```

## Assurance scope

Use Kani for SSI-owned acceptance decisions, exact identity and authorization
bindings, and the arithmetic that enforces resource limits. Use TLA+ for
state transitions that depend on operation order, such as single-use storage.
Signed reference models and differential tests exercise whole verifier
entry points. Conformance vectors and the [fuzz targets](../fuzz/fuzz_targets)
exercise real encodings and malformed inputs through the shipped parsers.

The next SSI proof targets are DPoP and attestation proof-of-possession
ordering at the signature and replay callbacks, mdoc CBOR scan-budget
accounting, and the authenticated recipient binding in the delivery
profiles. Current native tests cover representative cases in these paths.
Add adapter obligations when an adapter changes wire semantics or introduces
a new trust decision.

The issuing and presenting protocol crates own their session-state models.
Durable wallet or replay storage requires a model of the implementation's
persistence and concurrency contract. Cryptographic primitives, JOSE and
COSE verification, and zero-knowledge proof soundness belong to their
respective providers. SSI tests their integration through the authenticated
outputs of those interfaces.
