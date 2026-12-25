#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail
: "${RUNNER_TEMP:?missing external runner directory}"

# Only the interoperability lane needs the full SDK. Release verification
# consumes one schema from that same revision, outside the candidate tree.
revision=f50fd82b88a69b0872227b1d079b30c0cfd60041
digest=901e3e8bc959230fa656bf9cfdeb3141475b9bcf35afa730f657aa3b72e3053d
source="https://raw.githubusercontent.com/me-id/didme/$revision/meid/did/v1/did.proto"
stage=$(mktemp -d "$RUNNER_TEMP/ssi-schema.XXXXXXXX")
trap 'rm -f -- "$stage/did.proto"; rmdir -- "$stage"' EXIT
curl --disable --fail --silent --show-error --proto '=https' --max-filesize 65536 \
  --connect-timeout 15 --max-time 60 --retry 3 --output "$stage/did.proto" "$source"
(
  cd "$stage"
  printf '%s  did.proto\n' "$digest" | shasum -a 256 --check
  # Atomically publish the verified inode. Never overwrite or follow an
  # existing destination, including a link left by an earlier step.
  link did.proto ../ssi-did.proto
)

# The runner independently authenticates the schema and the generator inputs.
# Use the same checkout as the consumer command to avoid a second version pin.
bash .release-readiness/.github/actions/prepare-readiness/prepare.sh
