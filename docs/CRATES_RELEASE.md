# Publishing SSI components

The approved release set contains 36 component packages, all using the
`reallyme-` namespace. It includes `reallyme-trust-jades` and
`reallyme-eudi-rp-registration`. The composed `reallyme-ssi` facade remains
source-only. The workspace defaults to `publish = false`; public components
opt in explicitly and are checked against the approved package set.

## Release 0.10.0

Wait for the required upstream releases to reach the registry, update the
dependency requirements and lockfiles, then test the resolved versions.
Before pushing, run the manual check from a clean SSI checkout with the
release-readiness repository beside it.

```sh
RELEASE_READINESS_PUBLIC_REPO=true node ../release-readiness/scripts/check-before-push.mjs "$(git rev-parse HEAD)"
```

Run **Required CI**, fuzzing, secret scanning, and repository security for the
release commit. **Crates Package Preflight** takes version `0.10.0` and the full
source SHA. All 36 packages are built from that commit. The committed lockfiles
and conformance inventory identify the component versions used in preflight.

Initialize a first public repository from the reviewed commit's `git archive`
export. The export excludes fixtures with separate redistribution terms. Run
protobuf freshness and wire checks before approving the commit. Until the first
release tag, the wire check uses the reviewed initial schema. Keep the pinned
shared proto, JOSE, COSE, and release-readiness inputs accessible to preflight.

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

## Preflight and publication

Run **Crates Package Preflight** from `main` with the release version and full
source SHA.
Preflight requires **Required CI** for that exact SHA, verifies the approved
package set and dependency order, and builds, tests, and attests the extracted
crate archives. Its archive upload selects the certified release version.

CI, preflight and publication use the pinned release-readiness 0.10.0 runner.
The safety check covers overflow protection, Rust indexing, allocation
bounds, FFI panic guards and tracked fuzz harnesses.
The protobuf workflow uses the ReallyMe Buffa 0.1.6 runtime and matching
generators to verify the committed bindings.

Every job that runs the consumer check needs its own generator environment,
including the release candidate and archive dependency checks.
`scripts/prepare_readiness.sh` fetches only `meid/did/v1/did.proto` at the
SDK revision pinned by `protobuf-ci.yml`. It checks the SHA-256 digest before
placing the file in the runner's temporary directory. The pinned readiness
runner checks the digest independently and writes the generator plan to
`GITHUB_ENV` for subsequent steps. When updating the SDK, review the schema
and coordinate any digest change with the runner before updating both SSI
pins. The SDK interoperability job still requires the full checkout.

The private [evidence schema](../crates/proto/tools/release/ssi/release/v1/evidence.proto)
defines the upstream results, reports, bundle manifest, preflight receipt
and publication ledger. Those commands need Buf 1.75.0 on PATH. They build
the descriptor locally and preserve the existing JSON names, numeric run IDs,
explicit defaults, key order and final newline. A schema change requires
review of both writer and reader plus the independent byte comparisons.
These tooling messages are excluded from the published Rust bindings.

For offline compiler analysis, a trusted maintainer reviews the registry
sources and checksums in each workspace lock. Configure the protected
`RELEASE_READINESS_CI_CARGO_LOCKS` variable as a JSON object mapping
`Cargo.lock`, `fuzz/Cargo.lock`, `scripts/architecture/generator/Cargo.lock`
and `scripts/architecture/inspector/Cargo.lock` to their reviewed SHA-256
digests. Refresh approvals after dependency changes. A candidate workflow
must never derive its approval from the checkout it is verifying.

After preflight succeeds, run the `gh workflow run` command from its
**Release form inputs** summary. The command includes the release version and
full source SHA. The summary also lists both values for manual dispatch of
**Crates.io Release** on `main`.
Publication verifies that both values match the workflow head and reviewed
preflight. It verifies provenance for every reviewed archive, checks the approved
package set and order again, and publishes each dependency before its consumers.
Only a completed publication emits a ledger digest. The summary and final
release both check that digest against the ledger and verify the crate count,
names, publication order and completion states. Incomplete ledgers remain
available as recovery evidence.

The publisher includes optional, build, and versioned development dependencies
when ordering packages. A failed upload stops publication before dependent packages proceed.
The release summary lists every package from the publication ledger.

Inspect the complete current order locally with:

```sh
node scripts/inspect_publishable_crates.mjs
RELEASE_VERSION=0.10.0 node scripts/publish_crates_in_order.mjs order
```
