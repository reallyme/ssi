#!/usr/bin/env sh
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -eu

if [ "$#" -gt 1 ]; then
    echo "usage: sh scripts/check-trusted-list-host-consumer.sh [ssi-checkout]" >&2
    exit 2
fi

script_dir="$(cd "$(dirname "$0")" && pwd)"
ssi_root="$(cd "${1:-"$script_dir/.."}" && pwd)"
consumer="$(mktemp -d "${TMPDIR:-/tmp}/ssi-trusted-list-consumer.XXXXXX")"
trap 'rm -rf "$consumer"' EXIT
trap 'exit 1' HUP INT TERM

# Resolve from a standalone host package so workspace members cannot supply
# features or dependencies that the documented consumer would be missing.
ln -s "$ssi_root" "$consumer/ssi"
mkdir -p "$consumer/tests/fixtures"
cp "$script_dir/tests/trusted-list-host-consumer.rs" "$consumer/tests/ingest.rs"
fixtures="$ssi_root/crates/trust/tsl-openssl/tests/fixtures"
cp "$fixtures/signed_tsl.xml" "$fixtures/cert.pem" "$fixtures/root-cert.pem" \
    "$fixtures/signed_lotl.xml" "$fixtures/lotl-signer-cert.pem" "$fixtures/lotl-root-cert.pem" \
    "$consumer/tests/fixtures/"
cp "$ssi_root/Cargo.lock" "$consumer/Cargo.lock"

cat >"$consumer/Cargo.toml" <<'EOF'
[package]
name = "ssi-trusted-list-host-consumer"
version = "0.0.0"
edition = "2024"
rust-version = "1.100"
publish = false

[features]
xmlsec-ffi = ["identity-credential-trust-api/xmlsec-ffi"]

[dependencies]
identity-credential-trust-api = { path = "ssi/crates/trust/api", default-features = false, features = ["native"] }
reallyme-revocation = { path = "ssi/crates/revocation", default-features = false }
reallyme-trust-x509 = { path = "ssi/crates/trust/x509", default-features = false }
time = "^0.3.55"
EOF

cd "$consumer"
cargo test --test ingest
cargo test --locked --test ingest --features xmlsec-ffi
