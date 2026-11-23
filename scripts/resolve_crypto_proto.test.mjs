// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { cryptoProtoDirectory, ProtoDependencyError } from "./resolve_crypto_proto.mjs";

const packageRecord = {
  name: "reallyme-crypto-proto",
  source: "registry+https://github.com/rust-lang/crates.io-index",
  manifest_path: "/registry/packages with spaces/reallyme-crypto-proto/Cargo.toml",
};

test("protobuf generation resolves the unique published Crypto package", () => {
  assert.equal(cryptoProtoDirectory({ packages: [packageRecord, { name: "another-package" }] }),
    "/registry/packages with spaces/reallyme-crypto-proto/proto");
});

test("protobuf generation rejects malformed and ambiguous package inventories", () => {
  for (const value of [null, {}, { packages: null }, { packages: [null] }]) {
    assert.throws(() => cryptoProtoDirectory(value),
      { name: "ProtoDependencyError", code: "INVALID_METADATA" });
  }
  for (const packages of [[], [packageRecord, packageRecord]]) {
    assert.throws(() => cryptoProtoDirectory({ packages }),
      { name: "ProtoDependencyError", code: "AMBIGUOUS_CRYPTO_PACKAGE" });
  }
});

test("protobuf generation rejects unpublished, Git, and alternate-registry overrides", () => {
  for (const source of [null, "git+https://example.invalid/crypto", "registry+https://example.invalid/index"]) {
    assert.throws(() => cryptoProtoDirectory({ packages: [{ ...packageRecord, source }] }),
      { name: "ProtoDependencyError", code: "UNSUPPORTED_CRYPTO_SOURCE" });
  }
});

test("protobuf generation rejects malformed and shell-ambiguous manifest paths", () => {
  for (const manifest_path of [null, "relative/Cargo.toml", "/registry/not-a-manifest", "/registry/\n/Cargo.toml",
    `/registry/${"x".repeat(4096)}/Cargo.toml`]) {
    assert.throws(() => cryptoProtoDirectory({ packages: [{ ...packageRecord, manifest_path }] }),
      (error) => error instanceof ProtoDependencyError && error.code === "INVALID_CRYPTO_MANIFEST");
  }
});
