#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail

cargo fetch --locked
sha256sum Cargo.lock > "$RUNNER_TEMP/workspace-lock.sha256"
args=(--package "$PROOF_PACKAGE" --lib --no-default-features)
if [[ -n "$PROOF_FEATURES" ]]; then
  args+=(--features "$PROOF_FEATURES")
fi
results="$RUNNER_TEMP/verification.json"
# Keep the proof command below the job budget so failed runs can upload evidence.
CARGO_NET_OFFLINE=true timeout --verbose --kill-after=15s 20m \
  cargo kani "${args[@]}" --output-format terse -Z unstable-options -Z stubbing \
  --harness-timeout 6m --export-json "$results" >"$RUNNER_TEMP/verification.log" 2>&1 || {
    status=$?
    printf '%s\n' 'Proof qualification failed.' >&2
    exit "$status"
  }
sha256sum --check --strict "$RUNNER_TEMP/workspace-lock.sha256"
# A missing harness or unreachable coverage goal can otherwise leave
# the Kani command with a successful exit status.
jq --exit-status --argjson expected "$PROOF_COUNT" '
  .verification_results.results
  | length == $expected and all(.[];
      .status == "Success"
      and ([.checks[] | select(.category == "cover")] as $covers
        | ($covers | length > 0) and all($covers[]; .status == "Satisfied")))
' "$results"
