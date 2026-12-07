# Publishing SSI components

The approved release set contains 35 component packages, all using the
`reallyme-` namespace. It includes `reallyme-trust-jades` and
`reallyme-eudi-rp-registration`. The composed `reallyme-ssi` facade remains
source-only. The workspace defaults to `publish = false`; public components
opt in explicitly and are checked against the approved package set.

## Current release candidate: 0.9.0

All 65 workspace packages, the standalone fuzz package, and the private
architecture inspector use version 0.9.0.
This release fixes P-256 verification and adds ML-DSA and SLH-DSA-SHA2
signers for committed credentials. Run CI,
fuzz, secret-scanning, and repository-security workflows for the release
commit. Then run **Crates Package Preflight** with version `0.9.0` and the
full commit SHA. Publish after those gates pass.

SSI requires ReallyMe Crypto 0.5.3, Codec 0.4.7, Buffa 0.1.3, JOSE 0.8.3, and
COSE/COSE Proto 0.5.2. Production dependency declarations use crates.io
versions. Lockfiles and conformance evidence must match these releases before
packaging.

Retain the original signed MSO wrapper bytes during ISO 2021 verification.
Normalization changes authenticated content. The registry checksums and source
commits recorded in the lockfiles and conformance inventory identify the
component implementations used for verification.

All 35 packages use normal fresh-version packaging for 0.9.0. The historical
0.7.0 reuse policy does not apply to this version.

## Compatible dependency updates

Published Rust components retain Cargo caret requirements in their crate
manifests. Cargo can resolve a compatible Crypto patch through unchanged SSI
and JOSE releases when a consumer refreshes its lockfile. The repository's
committed locks keep development and release builds reproducible. Dependabot
covers the workspace, fuzz crate, and architecture inspector, including
transitive and security updates. Preflight checks the extracted crate manifests
and audits both the committed locks and a fresh consumer resolution.

Applications must rebuild and redeploy native binaries and Wasm modules to
pick up a Crypto update. The SSI release publishes Rust source crates. SDKs
that ship compiled SSI code need their own rebuild and release for the fix.

## JSON memory ownership

SSI uses the published `serde_json` dependency for local validation and packaged
consumer builds. Generated guards clear decoded identifying fields, and SSI
protects the input, output, and intermediate buffers it owns. Memory managed
internally by the third-party parser follows its upstream implementation and
is outside SSI's owned-buffer cleanup guarantee.

## Completed 0.7.0 recovery

The 0.7.0 release kept every workspace and fuzz package in lockstep. Its two
pre-existing archives, `reallyme-ssi-proto` and `reallyme-trust-x509`, were reused
unchanged, and it published the remaining 33 in dependency order. All 35 reviewed
archives were attested and recorded in the GitHub release's publication ledger.

The immutable checksums and original source commit remain recorded in
`scripts/prepublished_crates.json`. The narrowly scoped policy verifies every
archive member and the exact test-helper relocation approved for that recovery.
It applies only to 0.7.0 and never permits replacing an existing upload or
silently accepting an unreviewed source change. Those historical checksums,
versions, and source commits must not be rewritten for a subsequent release.

## Subsequent release workflows

The next normal workspace release includes all 35 packages. Run **Crates
Package Preflight** from `main` with the release version and full source SHA.
Preflight requires **Required CI** for that exact SHA, verifies the approved
package set and dependency order, and builds, tests, and attests the extracted
crate archives. Its archive upload selects the certified release version.

CI, preflight, and publication use the pinned release-readiness 0.9.17 runner.
The protobuf workflow uses the ReallyMe Buffa 0.1.3 runtime and matching
generators to verify the committed bindings.

After preflight succeeds, run the `gh workflow run` command from its
**Release form inputs** summary. The command includes the release version and
full source SHA. The summary also lists both values for manual dispatch of
**Crates.io Release** on `main`.
Publication verifies that both values match the workflow head and reviewed
preflight. It verifies provenance for all 35 archives, checks the approved
package set and order again, and publishes each dependency before its consumers.
The publisher includes optional, build, and versioned development dependencies
when ordering packages. A failed upload stops publication before dependent packages proceed.
The release summary lists every package from the publication ledger.

Inspect the complete current order locally with:

```sh
node scripts/inspect_publishable_crates.mjs
RELEASE_VERSION=0.9.0 node scripts/publish_crates_in_order.mjs order
```
