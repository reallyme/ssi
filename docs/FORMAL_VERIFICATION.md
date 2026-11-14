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

The aggregation proofs take check outcomes and mandatory flags as inputs. The
presentation evidence proofs start from caller-provided facts. The
certificate-status proofs take typed source outcomes, and the freshness
proof takes the authenticated timestamps. Signature verification, certificate
path construction, claim reconstruction, network retrieval, and protocol
session state require their own evidence and validation.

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
```

The [Formal verification workflow](../.github/workflows/formal-verification.yml)
runs on manual dispatch. It records the Kani results and requires every
expected harness to pass and every coverage goal to be reachable.

## Next proof targets

| Priority | Area | Method and proof obligation |
| --- | --- | --- |
| P0 | Credential evidence construction | Use Kani to check that each profile maps authentication, issuer trust, time, status, and required subject binding to the correct check and mandatory flag. |
| P0 | SD-JWT disclosure and holder binding | Use Kani for digest lookup, duplicate rejection, and key and context selection. Compare nested disclosure reconstruction against an independent reference model over bounded claim trees. Assume correct hash and signature primitives. |
| P0 | X.509 and trusted-list policy | Extend Kani coverage to configured root selection, candidate path construction, and the signature-to-status boundary. Model trusted service history and evaluation-time transitions in TLA+ once those state transitions are explicit in the implementation. |
| P0 | mdoc issuer and device authentication | Use Kani for digest namespace lookup, MSO device-key authorization, and the requirement that issuer authentication, device authentication, and session transcript checks each succeed where the profile requires them. Use conformance vectors for byte-level COSE structures. |
| P1 | Claim paths and presentation matching | Use bounded Kani proofs for canonical identity and requirement matching, with property tests for larger nested claim trees and disclosure sets. |
| P1 | DID verification relationships | Use Kani to check that a resolved method is bound to the intended document and is authorized for the requested relationship. |
