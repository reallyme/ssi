#!/usr/bin/env sh
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

# This file is sourced by proto entrypoints. Keeping the module inventory in
# one place prevents generation and lint from silently resolving different
# copies of the same contract.
PROTO_SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
SSI_ROOT="$(cd "${PROTO_SCRIPT_DIR}/.." && pwd)"
# shellcheck disable=SC2034 # Exported to scripts that source this inventory.
GITHUB_ROOT="$(cd "${SSI_ROOT}/../.." && pwd)"

# shellcheck disable=SC2034 # Exported to scripts that source this inventory.
BUF_CONFIG_JSON='{"version":"v2","modules":[{"path":"me-id/protos","excludes":["me-id/protos/reallyme/crypto","me-id/protos/target"]},{"path":"crypto/proto"},{"path":"reallyme/ssi/crates/proto/proto"}],"lint":{"use":["STANDARD"]},"breaking":{"use":["FILE"]},"deps":["buf.build/googleapis/googleapis"]}'

# CI can use its pinned compatibility checkout during the repository transition.
# An explicit path supports independent workspaces and must resolve before use.
resolve_didme_proto_root() {
  if [ -n "${DIDME_PROTO_ROOT:-}" ]; then
    (CDPATH='' cd -- "${DIDME_PROTO_ROOT}" && pwd)
  elif [ -f "${GITHUB_ROOT}/me-id/didme/meid/did/v1/did.proto" ]; then
    printf '%s\n' "${GITHUB_ROOT}/me-id/didme"
  else
    printf '%s\n' "${GITHUB_ROOT}/me-id/protos"
  fi
}

# Stage the generation workspace in a private temporary directory so buf reads
# the committed buf.lock. An inline --config against GITHUB_ROOT has no lock
# file and would silently resolve the newest remote dependency revision.
stage_buf_workspace() {
  BUF_WORKSPACE="$(mktemp -d "${TMPDIR:-/tmp}/ssi-buf-workspace.XXXXXX")"
  trap 'rm -rf "${BUF_WORKSPACE}"' EXIT INT TERM
  mkdir -p "${BUF_WORKSPACE}/me-id" "${BUF_WORKSPACE}/crypto" "${BUF_WORKSPACE}/reallyme/ssi/crates/proto"
  DIDME_CONTRACT_ROOT="$(resolve_didme_proto_root)" || return
  ln -s "${DIDME_CONTRACT_ROOT}" "${BUF_WORKSPACE}/me-id/protos"
  # The shared checkout includes an older Crypto snapshot. Resolve imports from
  # the locked package so generated bindings and the Rust runtime share one API.
  CRYPTO_PROTO_ROOT="$(node "${SSI_ROOT}/scripts/resolve_crypto_proto.mjs")"
  ln -s "${CRYPTO_PROTO_ROOT}" "${BUF_WORKSPACE}/crypto/proto"
  ln -s "${SSI_ROOT}/crates/proto/proto" "${BUF_WORKSPACE}/reallyme/ssi/crates/proto/proto"
  printf '%s\n' "${BUF_CONFIG_JSON}" > "${BUF_WORKSPACE}/buf.yaml"
  cp "${SSI_ROOT}/buf.lock" "${BUF_WORKSPACE}/buf.lock"
}

stage_native_module() {
# Native contracts describe typed Rust arguments. They are not service or
# transport schemas and are compiled separately from the published codecs.
ln -s "${SSI_ROOT}/crates/proto/native" "${BUF_WORKSPACE}/native"
node --input-type=module - "${BUF_WORKSPACE}/buf.yaml" <<'NODE'
import { readFileSync, writeFileSync } from "node:fs";
const path = process.argv[2];
const config = JSON.parse(readFileSync(path, "utf8"));
config.modules.push({ path: "native" });
writeFileSync(path, JSON.stringify(config));
NODE
}
