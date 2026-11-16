#!/usr/bin/env sh
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -eu

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "usage: $0 --check|--write [serde_json crate archive]" >&2
  exit 1
fi
case "$1" in
  --check|--write) mode="$1" ;;
  *) echo "expected --check or --write" >&2; exit 1 ;;
esac

ssi_root="$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)"
version="1.0.154"
checksum="e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6"
temporary="$(mktemp -d)"
trap 'rm -rf "$temporary"' EXIT HUP INT TERM
archive="${2:-$temporary/serde_json.crate}"
if [ "$#" -eq 1 ]; then
  curl --fail --silent --show-error --location \
    "https://static.crates.io/crates/serde_json/serde_json-$version.crate" \
    --output "$archive"
fi
actual="$(shasum -a 256 < "$archive")"
if [ "${actual%% *}" != "$checksum" ]; then
  echo "serde_json crate archive checksum mismatch" >&2
  exit 1
fi

tar -xzf "$archive" -C "$temporary"
upstream="$temporary/serde_json-$version"
bindings="$temporary/serde_json"
mkdir -p "$bindings/tests"
cp -R "$upstream/src" "$bindings/src"
for file in LICENSE-APACHE LICENSE-MIT README.md build.rs; do
  cp "$upstream/$file" "$bindings/$file"
done
cp "$upstream/Cargo.toml.orig" "$bindings/Cargo.toml"
patch -s -d "$bindings" -p1 < "$ssi_root/vendor/serde_json/patches/scratch.patch"
cp "$ssi_root/vendor/serde_json/src/scratch.rs" "$bindings/src/scratch.rs"
cp "$ssi_root/vendor/serde_json/tests/scratch_reuse.rs" "$bindings/tests/scratch_reuse.rs"

generated="$ssi_root/vendor/generated/serde_json"
if [ "$mode" = "--check" ]; then
  diff -qr "$generated" "$bindings"
else
  rm -rf "$generated"
  mkdir -p "$(dirname "$generated")"
  mv "$bindings" "$generated"
fi
