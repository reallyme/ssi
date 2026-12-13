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

## Assurance scope

Use Kani for SSI-owned acceptance decisions, exact identity and authorization
bindings, and the arithmetic that enforces resource limits. Use TLA+ for
state transitions that depend on operation order, such as single-use storage.
Signed reference models and differential tests exercise whole verifier
entry points. Conformance vectors and the [fuzz targets](../fuzz/fuzz_targets)
exercise real encodings and malformed inputs through the shipped parsers.

The issuing and presenting protocol crates own their session-state models.
Durable wallet or replay storage requires a model of the implementation's
persistence and concurrency contract. Cryptographic primitives, JOSE and
COSE verification, and zero-knowledge proof soundness belong to their
respective providers. SSI tests their integration through the authenticated
outputs of those interfaces.
