#!/usr/bin/env sh
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"

# shellcheck source=scripts/proto-workspace.sh
. "${SCRIPT_DIR}/proto-workspace.sh"

for generator in protoc-gen-reallyme-buffa protoc-gen-reallyme-buffa-packaging; do
  if ! version=$("$generator" --version) || [ "$version" != "$generator 0.1.5" ]; then
    echo "Expected $generator 0.1.5" >&2
    exit 1
  fi
done

# Generate every SSI-owned package in one descriptor set so imported messages
# resolve inside the canonical Rust proto crate instead of through compatibility
# packages. The external crypto package remains owned by its source repository.
stage_buf_workspace
buf generate "${BUF_WORKSPACE}" \
  --template "${SSI_ROOT}/buf.gen.yaml" \
  --include-imports \
  --path "${BUF_WORKSPACE}/me-id/protos/meid/did/v1/did.proto" \
  --path "${BUF_WORKSPACE}/reallyme/ssi/crates/proto/proto/identity" \
  --path "${BUF_WORKSPACE}/reallyme/ssi/crates/proto/proto/reallyme"

buf build "${BUF_WORKSPACE}" \
  --as-file-descriptor-set \
  --path "${BUF_WORKSPACE}/reallyme/ssi/crates/proto/proto/identity/credential/v1/credential.proto" \
  --path "${BUF_WORKSPACE}/reallyme/ssi/crates/proto/proto/identity/credential/v1/claims.proto" \
  --path "${BUF_WORKSPACE}/reallyme/ssi/crates/proto/proto/identity/contact/v1" \
  --path "${BUF_WORKSPACE}/reallyme/ssi/crates/proto/proto/identity/delivery/web/legacy/v1" \
  --path "${BUF_WORKSPACE}/reallyme/ssi/crates/proto/proto/identity/delivery/siop/legacy/v1" \
  --path "${BUF_WORKSPACE}/reallyme/ssi/crates/proto/proto/identity/status/legacy/v1" \
  --path "${BUF_WORKSPACE}/reallyme/ssi/crates/proto/proto/identity/oauth/legacy/v1" \
  --path "${BUF_WORKSPACE}/reallyme/ssi/crates/proto/proto/identity/json/legacy/v1" \
  --path "${BUF_WORKSPACE}/reallyme/ssi/crates/proto/proto/identity/credential/v1/signed_credential_transport.proto" \
  --path "${BUF_WORKSPACE}/reallyme/ssi/crates/proto/proto/identity/credential/legacy/v1" \
  --path "${BUF_WORKSPACE}/reallyme/ssi/crates/proto/proto/identity/credential/mdoc/legacy/v1" \
  --path "${BUF_WORKSPACE}/reallyme/ssi/crates/proto/proto/identity/did/document/legacy/v1" \
  --path "${BUF_WORKSPACE}/reallyme/ssi/crates/proto/proto/identity/did/attestation/legacy/v1" \
  --path "${BUF_WORKSPACE}/reallyme/ssi/crates/proto/proto/identity/did/projection/legacy/v1" \
  --path "${BUF_WORKSPACE}/reallyme/ssi/crates/proto/proto/identity/did/validation/legacy/v1" \
  --path "${BUF_WORKSPACE}/reallyme/ssi/crates/proto/proto/identity/eudi/registration/legacy/v1" \
  --path "${BUF_WORKSPACE}/reallyme/ssi/crates/proto/proto/identity/presentation/policy/legacy/v1" \
  --path "${BUF_WORKSPACE}/reallyme/ssi/crates/proto/proto/identity/profile/legacy/v1" \
  --path "${BUF_WORKSPACE}/reallyme/ssi/crates/proto/proto/identity/trust/revocation/legacy/v1" \
  --path "${BUF_WORKSPACE}/reallyme/ssi/crates/proto/proto/identity/trust/jades/legacy/v1" \
  --output "${BUF_WORKSPACE}/legacy-projections.binpb"
cargo run --locked --quiet --manifest-path "${SSI_ROOT}/Cargo.toml" \
  --package reallyme-ssi-proto --no-default-features --example generate_legacy_projections -- \
  "${BUF_WORKSPACE}/legacy-projections.binpb" "${SSI_ROOT}/crates/proto/src/generated/buffa" \
  "${SSI_ROOT}/crates/delivery/contact/core/src/cbor/contact_projection.rs"

# Emit the canonical projections through Buf. Each published crate needs
# its own byte-identical copy because Cargo packages are self-contained.
stage_native_module
buf lint "${BUF_WORKSPACE}" --path "${BUF_WORKSPACE}/native/identity"
buf generate "${BUF_WORKSPACE}" --template "${SSI_ROOT}/crates/proto/native/buf.gen.yaml" \
  --output "${SSI_ROOT}/crates/proto/native"
node "${SSI_ROOT}/scripts/package-native.mjs"

node "${SSI_ROOT}/scripts/sync-did-crypto-proto-boundary.mjs"

# Keep generated Rust byte-for-byte aligned with the repository formatter so
# freshness checks and `cargo fmt --check` agree on the canonical output.
cargo fmt --package reallyme-ssi-proto --package reallyme-keys --manifest-path "${SSI_ROOT}/Cargo.toml"
