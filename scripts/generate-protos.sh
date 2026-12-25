#!/usr/bin/env sh
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"

# shellcheck source=scripts/proto-workspace.sh
. "${SCRIPT_DIR}/proto-workspace.sh"

for generator in protoc-gen-reallyme-buffa protoc-gen-reallyme-buffa-packaging; do
  if ! version=$("$generator" --version) || [ "$version" != "$generator 0.1.6" ]; then
    echo "Expected $generator 0.1.6" >&2
    exit 1
  fi
done

# The inspector is a private subprocess protocol and must stay outside
# the public SSI descriptor set and published Rust packages.
(
  cd "${SSI_ROOT}/scripts/architecture/inspector"
  buf lint "${SSI_ROOT}/crates/proto/tools/inspection"
  buf generate "${SSI_ROOT}/crates/proto/tools/inspection"
  rustfmt --edition 2021 src/generated/mod.rs
)

# Generate every SSI-owned package in one descriptor set so imported messages
# resolve inside the canonical Rust proto crate instead of through compatibility
# packages. The external crypto package remains owned by its source repository.
cd "${SSI_ROOT}"
case "$#" in
  0)
    # Build only the generator, even when the consumer bindings are stale.
    cargo build --locked --quiet --manifest-path scripts/architecture/generator/Cargo.toml \
      --target-dir "${SSI_ROOT}/target/ssi-generator"
    export PATH="${SSI_ROOT}/target/ssi-generator/debug:$PATH"
    stage_buf_workspace
    ;;
  1)
    [ "$1" = "--isolated" ] || exit 2
    stage_buf_workspace "${DIDME_PROTO_ROOT:?}" "${CRYPTO_PROTO_ROOT:?}"
    ;;
  *) exit 2 ;;
esac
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
  --path "${BUF_WORKSPACE}/reallyme/ssi/crates/proto/proto/identity/json/v1" \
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
mkdir -p crates/delivery/contact/core/src/cbor
generate_legacy_projections \
  "${BUF_WORKSPACE}/legacy-projections.binpb" "${SSI_ROOT}/crates/proto/src/generated/buffa" \
  "${SSI_ROOT}/crates/delivery/contact/core/src/cbor/contact_projection.rs"

# Emit the canonical projections through Buf. Each published crate needs
# its own byte-identical copy because Cargo packages are self-contained.
stage_native_module
buf lint "${BUF_WORKSPACE}" --path "${BUF_WORKSPACE}/native/identity"
buf generate "${BUF_WORKSPACE}" --template "${SSI_ROOT}/crates/proto/native/buf.gen.yaml" \
  --output "${SSI_ROOT}/crates/proto/native"
node "${SSI_ROOT}/scripts/package-native.mjs"

if [ "$#" -eq 0 ]; then
  node "${SSI_ROOT}/scripts/sync-did-crypto-proto-boundary.mjs"
fi

# Format just the generated Rust module roots. Traversing the consumer crate
# would require staging its handwritten modules in the isolated verifier.
rustfmt --edition 2021 --config skip_children=true \
  crates/proto/src/generated/buffa/identity.credential.mdoc.legacy.v1.mod.rs \
  crates/proto/src/generated/buffa/mod.rs \
  crates/proto/src/generated/buffa/identity.credential.v1.signed_credential_transport.__cbor.rs \
  crates/proto/src/generated/guarded_did/meid.did.v1.mod.rs \
  crates/proto/src/generated/buffa/identity.credential.legacy.v1.mod.rs \
  crates/proto/src/generated/buffa/identity.delivery.web.legacy.v1.mod.rs \
  crates/proto/src/generated/buffa/identity.delivery.siop.legacy.v1.mod.rs \
  crates/proto/src/generated/buffa/identity.status.legacy.v1.mod.rs \
  crates/proto/src/generated/buffa/identity.oauth.legacy.v1.mod.rs \
  crates/proto/src/generated/buffa/identity.json.v1.mod.rs \
  crates/proto/src/generated/buffa/identity.trust.jades.legacy.v1.mod.rs \
  crates/proto/src/generated/buffa/identity.did.validation.legacy.v1.mod.rs \
  crates/proto/src/generated/buffa/identity.did.attestation.legacy.v1.mod.rs \
  crates/proto/src/generated/buffa/identity.did.document.legacy.v1.mod.rs \
  crates/proto/src/generated/buffa/identity.did.projection.legacy.v1.mod.rs \
  crates/proto/src/generated/buffa/identity.presentation.policy.legacy.v1.mod.rs \
  crates/proto/src/generated/buffa/identity.profile.legacy.v1.mod.rs \
  crates/proto/src/generated/buffa/identity.eudi.registration.legacy.v1.mod.rs \
  crates/proto/src/generated/buffa/identity.trust.revocation.legacy.v1.mod.rs \
  crates/proto/src/generated/guarded_common/reallyme.identity.common.v1.mod.rs \
  crates/proto/src/generated/guarded_eudi/identity.eudi.v1.mod.rs \
  crates/proto/src/generated/buffa/legacy_json_shapes.rs \
  crates/proto/src/generated/buffa/legacy_wire_labels.rs \
  crates/keys/src/generated/mod.rs
