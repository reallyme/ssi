# Publishing SSI components

The approved release set contains 35 component packages, all using the
`reallyme-` namespace. It includes `reallyme-trust-jades` and
`reallyme-eudi-rp-registration`. The composed `reallyme-ssi` facade remains
source-only. The workspace defaults to `publish = false`; public components
opt in explicitly and are checked against the approved package set.

## Current release candidate: 0.7.1

All 65 workspace packages and the standalone fuzz package use version 0.7.1.
The approved public set remains 35 packages. This release adds complete AIA
AccessDescription and GeneralName projections. Run the complete Rust, fuzz,
secret-scanning, and repository-security workflows for the release commit,
then **Crates Package Preflight** with version `0.7.1`. Publish only after
those gates pass.

All 35 packages use normal fresh-version packaging for 0.7.1. The historical
0.7.0 reuse policy does not apply to this version.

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
Package Preflight** on the current main release commit with that release's
version. Preflight verifies the approved package set and dependency order,
builds and tests extracted package archives, and attests those archives after
the full Rust CI run succeeds. Its archive upload selects the certified release
version so cached archives from earlier releases are excluded.

Run **Crates.io Release** for the same commit after preflight succeeds. It
verifies provenance for all 35 archives, checks the approved package set and
order again, and publishes each dependency before its consumers. The publisher
includes optional, build, and versioned development dependencies when ordering
packages. A failed upload stops publication before dependent packages proceed.
The release summary lists every package from the publication ledger.

Inspect the complete current order locally with:

```sh
node scripts/inspect_publishable_crates.mjs
RELEASE_VERSION=0.7.1 node scripts/publish_crates_in_order.mjs order
```
