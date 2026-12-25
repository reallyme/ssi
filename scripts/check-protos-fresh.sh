#!/usr/bin/env sh
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -eu

SSI_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
INSPECTOR_DIR="${SSI_ROOT}/scripts/architecture/inspector/src/generated"
GENERATED_DIR="${SSI_ROOT}/crates/proto/src/generated/buffa"
GUARDED_DID_DIR="${SSI_ROOT}/crates/proto/src/generated/guarded_did"
GUARDED_COMMON_DIR="${SSI_ROOT}/crates/proto/src/generated/guarded_common"
GUARDED_EUDI_DIR="${SSI_ROOT}/crates/proto/src/generated/guarded_eudi"
PRIVATE_KEYS_DIR="${SSI_ROOT}/crates/keys/src/generated"
CONTACT_PROJECTION="crates/delivery/contact/core/src/cbor/contact_projection.rs"
SNAPSHOT_DIR="$(mktemp -d)"
trap 'rm -rf "${SNAPSHOT_DIR}"' EXIT HUP INT TERM

# Compare the generated working tree with its own pre-run bytes. A Git diff
# against HEAD would reject valid, uncommitted schema and binding changes.
cp -R "${INSPECTOR_DIR}" "${SNAPSHOT_DIR}/inspector"
cp -R "${GENERATED_DIR}" "${SNAPSHOT_DIR}/buffa"
cp -R "${GUARDED_DID_DIR}" "${SNAPSHOT_DIR}/guarded_did"
cp -R "${GUARDED_COMMON_DIR}" "${SNAPSHOT_DIR}/guarded_common"
cp -R "${GUARDED_EUDI_DIR}" "${SNAPSHOT_DIR}/guarded_eudi"
cp -R "${PRIVATE_KEYS_DIR}" "${SNAPSHOT_DIR}/keys"
cp "${SSI_ROOT}/${CONTACT_PROJECTION}" "${SNAPSHOT_DIR}/contact_projection.rs"
# The signed ETSI shapes are generated from the same descriptor set as
# their owned protobuf bindings. Compare both during the freshness gate.
snapshot_projections() {
  find "${SSI_ROOT}/crates" -type f \( -name '*_api.rs' -o -name '*_projection.rs' \) -exec shasum -a 256 {} + | LC_ALL=C sort
}
snapshot_projections > "${SNAPSHOT_DIR}/registration.before"
"${SSI_ROOT}/scripts/generate-protos.sh"
snapshot_projections > "${SNAPSHOT_DIR}/registration.after"
diff -u "${SNAPSHOT_DIR}/registration.before" "${SNAPSHOT_DIR}/registration.after"

for module in crates/proto/src/generated/guarded_eudi/identity.eudi.v1.mod.rs crates/proto/src/generated/guarded_common/reallyme.identity.common.v1.mod.rs crates/proto/src/generated/buffa/mod.rs crates/proto/src/generated/guarded_did/meid.did.v1.mod.rs crates/keys/src/generated/mod.rs "${CONTACT_PROJECTION}"; do
  if git -C "${SSI_ROOT}" check-ignore -q "$module"; then
    echo "generated protobuf bindings are ignored: $module" >&2
    exit 1
  fi
done

if ! diff -qr "${SNAPSHOT_DIR}/inspector" "${INSPECTOR_DIR}" ||
   ! diff -qr "${SNAPSHOT_DIR}/buffa" "${GENERATED_DIR}" ||
   ! diff -qr "${SNAPSHOT_DIR}/guarded_did" "${GUARDED_DID_DIR}" ||
   ! diff -qr "${SNAPSHOT_DIR}/guarded_common" "${GUARDED_COMMON_DIR}" ||
   ! diff -qr "${SNAPSHOT_DIR}/guarded_eudi" "${GUARDED_EUDI_DIR}" ||
   ! diff -qr "${SNAPSHOT_DIR}/keys" "${PRIVATE_KEYS_DIR}" ||
   ! cmp -s "${SNAPSHOT_DIR}/contact_projection.rs" "${SSI_ROOT}/${CONTACT_PROJECTION}"; then
  echo "generated protobuf bindings differ from the pre-run working tree" >&2
  exit 1
fi

# A clean CI checkout contains only checked-in files, so the directory
# comparison also catches bindings missing from the checked-in tree. Locally
# a freshly generated file can be compared before it has been staged.
echo "generated protobuf bindings are fresh"
