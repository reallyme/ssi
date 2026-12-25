#!/usr/bin/env sh
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -eu
# shellcheck source=scripts/proto-workspace.sh
. "$(dirname "$0")/proto-workspace.sh"
DIDME_PROTO_ROOT="$(resolve_didme_proto_root)"
export DIDME_PROTO_ROOT
test_root="$(mktemp -d "${TMPDIR:-/tmp}/didme-mandate-interop.XXXXXX")"
trap 'rm -rf "$test_root"' EXIT HUP INT TERM

# Keep the independent relay binding test-local. The mandate schema belongs
# to the SDK and must never be exported as an SSI-owned public contract.
(
  stage_buf_workspace
  buf generate "$BUF_WORKSPACE" \
    --template "$SSI_ROOT/conformance/didme/buf.gen.yaml" \
    --output "$test_root" \
    --path "$BUF_WORKSPACE/me-id/protos/meid/mandate/v1/mandate.proto"
)

# The SDK is tested from its local checkout until its crate is published.
# Normal SSI builds do not acquire a dependency on the sibling checkout.
python3 - "$SSI_ROOT" "$DIDME_PROTO_ROOT" "$test_root" <<'PY'
import json
import sys
from pathlib import Path

ssi, sdk, output = map(Path, sys.argv[1:])
def quoted(path):
    return json.dumps(str(path.resolve()))
(output / "Cargo.toml").write_text(f"""
[package]
name = "didme-mandate-interop"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
thiserror = "2"
buffa = {{ package = "reallyme-buffa", version = "^0.1.6" }}
reallyme-crypto-proto = {{ version = "^0.6.1", features = ["generated"] }}
reallyme-codec = {{ version = "^0.5.2", default-features = false, features = ["base64", "base64url", "cbor"] }}
didme = {{ path = {quoted(sdk)} }}
reallyme-did-core = {{ path = {quoted(ssi / "crates/did/core/engine")} }}
reallyme-ssi-proto = {{ path = {quoted(ssi / "crates/proto")} }}
serde = {{ version = "1", features = ["derive"] }}
serde_json = "1"

[[test]]
name = "did"
path = {quoted(ssi / "conformance/didme/tests/did.rs")}

[[test]]
name = "mandate"
path = {quoted(ssi / "conformance/didme/tests/mandate.rs")}
""", encoding="utf-8")
PY

cargo test --manifest-path "$test_root/Cargo.toml" --test did --test mandate "$@"
