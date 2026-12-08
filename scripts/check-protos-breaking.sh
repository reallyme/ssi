#!/usr/bin/env sh
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -eu

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
  echo "usage: scripts/check-protos-breaking.sh <baseline-git-ref>" >&2
  exit 2
fi

BASELINE_REF=$1
case "${BASELINE_REF}" in
  -* | *[!A-Za-z0-9._/-]*)
    echo "baseline Git ref contains unsupported characters" >&2
    exit 2
    ;;
esac

git cat-file -e "${BASELINE_REF}^{commit}"

# shellcheck source=scripts/proto-workspace.sh
. "$(dirname "$0")/proto-workspace.sh"

BREAKING_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/ssi-proto-breaking.XXXXXX")"
trap 'rm -rf "${BREAKING_ROOT}"' EXIT INT TERM

mkdir -p \
  "${BREAKING_ROOT}/baseline-source" \
  "${BREAKING_ROOT}/baseline/me-id" \
  "${BREAKING_ROOT}/baseline/crypto" \
  "${BREAKING_ROOT}/baseline/reallyme/ssi/crates/proto" \
  "${BREAKING_ROOT}/current/me-id" \
  "${BREAKING_ROOT}/current/crypto" \
  "${BREAKING_ROOT}/current/reallyme/ssi/crates/proto"

git archive "${BASELINE_REF}" crates/proto/proto \
  | tar -x -C "${BREAKING_ROOT}/baseline-source"

ln -s "${GITHUB_ROOT}/me-id/protos" "${BREAKING_ROOT}/baseline/me-id/protos"
ln -s "${BREAKING_ROOT}/baseline-source/crates/proto/proto" \
  "${BREAKING_ROOT}/baseline/reallyme/ssi/crates/proto/proto"
ln -s "${GITHUB_ROOT}/me-id/protos" "${BREAKING_ROOT}/current/me-id/protos"
ln -s "${SSI_ROOT}/crates/proto/proto" \
  "${BREAKING_ROOT}/current/reallyme/ssi/crates/proto/proto"

CRYPTO_PROTO_ROOT="$(node "${SSI_ROOT}/scripts/resolve_crypto_proto.mjs")"
for workspace in baseline current; do
  ln -s "${CRYPTO_PROTO_ROOT}" "${BREAKING_ROOT}/${workspace}/crypto/proto"
  printf '%s\n' "${BUF_CONFIG_JSON}" > "${BREAKING_ROOT}/${workspace}/buf.yaml"
  cp "${SSI_ROOT}/buf.lock" "${BREAKING_ROOT}/${workspace}/buf.lock"
  buf build "${BREAKING_ROOT}/${workspace}" \
    --output "${BREAKING_ROOT}/${workspace}.binpb"
done

REPORT="${BREAKING_ROOT}/breaking.jsonl"
if buf breaking "${BREAKING_ROOT}/current.binpb" \
  --against "${BREAKING_ROOT}/baseline.binpb" \
  --config '{"version":"v2","breaking":{"use":["WIRE_JSON"]}}' \
  --error-format json > "$REPORT"; then
  exit 0
else
  BREAKING_STATUS=$?
fi

# These diagnostics are approved only for the exact 0.8.4-to-0.9.0 schema.
# Keep WIRE_JSON active for all other changes and for future release baselines.
BASELINE_SHA="$(git rev-parse "${BASELINE_REF}^{commit}")"
CREDENTIAL_BLOB="$(git hash-object crates/proto/proto/identity/credential/v1/credential.proto)"
if [ "$BREAKING_STATUS" -eq 100 ] && node --input-type=module - \
  "$BASELINE_SHA" "$CREDENTIAL_BLOB" "$REPORT" <<'JS'
import { readFileSync } from "node:fs";

const [, , baseline, blob, report] = process.argv;
const policy = JSON.parse(readFileSync("contracts/credential-v1-wire-migration.json", "utf8"));
if (
  baseline !== policy.baseline ||
  blob !== policy.schema_blob ||
  policy.schema !== "crates/proto/proto/identity/credential/v1/credential.proto"
) process.exit(1);

const key = ({ path, type, message }) => JSON.stringify([path, type, message]);
const allowed = policy.diagnostics.map(key).sort();
const actual = readFileSync(report, "utf8").trim().split("\n")
  .map((line) => key(JSON.parse(line))).sort();
if (JSON.stringify(actual) !== JSON.stringify(allowed)) process.exit(1);

console.log("Verified the eight approved credential v1 migration diagnostics against SSI 0.8.4.");
JS
then
  exit 0
fi

cat "$REPORT" >&2
exit "$BREAKING_STATUS"
