#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Buffa's Rust producer tests and Buf's Go protobuf runtime consume the same
// vectors. Independent serialization and enum reflection catch changes that a
// Rust-to-Rust round trip, or an assertion on a Rust variant name, cannot catch.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const commonSchema = "crates/proto/proto/reallyme/identity/common/v1/errors.proto";
const coreSchema = "crates/proto/proto/reallyme/identity_core/v1/errors.proto";
const stackType = "reallyme.identity.common.v1.IdentityStackError";

function buf(args, input) {
  const result = spawnSync("buf", args, {
    cwd: root,
    input,
    maxBuffer: 16 * 1024 * 1024,
    timeout: 30_000,
  });
  assert.equal(result.error, undefined, "Buf must be installed");
  assert.equal(result.status, 0, "Buf conversion must succeed");
  return result.stdout;
}

function descriptor(schema) {
  return JSON.parse(buf([
    "build", schema, "--as-file-descriptor-set", "--exclude-source-info",
    "-o", "-#format=json",
  ]).toString("utf8"));
}

const enums = new Map();
function registerEnums(schema) {
  const decoded = descriptor(schema);
  assert.ok(Array.isArray(decoded.file));
  for (const file of decoded.file) {
    assert.equal(typeof file.package, "string");
    for (const enumeration of file.enumType ?? []) {
      assert.ok(Array.isArray(enumeration.value));
      enums.set(`${file.package}.${enumeration.name}`, new Map(
        enumeration.value.map((value) => [value.name, value.number ?? 0]),
      ));
    }
  }
}
registerEnums(commonSchema);
registerEnums(coreSchema);

// Read the exact pinned packages rather than copying their enum contracts into
// SSI. Cargo's locked metadata also supports vendored and path-resolved inputs.
const metadataResult = spawnSync("cargo", ["metadata", "--locked", "--format-version=1"], {
  cwd: root,
  maxBuffer: 32 * 1024 * 1024,
  timeout: 120_000,
});
assert.equal(metadataResult.error, undefined, "Cargo metadata must be available");
assert.equal(metadataResult.status, 0, "locked dependency metadata must resolve");
const metadata = JSON.parse(metadataResult.stdout.toString("utf8"));
assert.ok(Array.isArray(metadata.packages));
for (const owner of ["crypto", "jose", "cose", "codec"]) {
  const packages = metadata.packages.filter((entry) => entry.name === `reallyme-${owner}-proto`);
  assert.equal(packages.length, 1, "exactly one pinned owner contract must resolve");
  registerEnums(resolve(dirname(packages[0].manifest_path), "proto"));
}

function checkReason(expected) {
  assert.equal(typeof expected.reason_enum, "string");
  assert.equal(typeof expected.reason, "string");
  assert.ok(Number.isSafeInteger(expected.reason_code));
  assert.ok(expected.reason_code >= 0 && expected.reason_code <= 0xffff_ffff);
  const reasons = enums.get(expected.reason_enum);
  assert.ok(reasons instanceof Map, "reason enum must be owned by a schema");
  assert.equal(reasons.get(expected.reason), expected.reason_code);
  const domains = enums.get("reallyme.identity.common.v1.IdentityStackErrorDomain");
  assert.ok(domains.has(expected.domain), "domain must be owned by the envelope schema");
}

const vectors = JSON.parse(readFileSync(resolve(root, "vectors/failure-mapping.json"), "utf8"));
assert.ok(Array.isArray(vectors.cases) && vectors.cases.length > 0);
const ids = new Set();
for (const expected of vectors.cases) {
  assert.equal(typeof expected.id, "string");
  assert.ok(!ids.has(expected.id), "case identifiers must be unique");
  ids.add(expected.id);
  checkReason(expected);
  assert.match(expected.wire_hex, /^(?:[0-9a-f]{2})+$/u);
  const wire = Buffer.from(expected.wire_hex, "hex");
  const decoded = JSON.parse(buf([
    "convert", commonSchema, `--type=${stackType}`,
    "--from=-#format=binpb", "--to=-#format=json",
  ], wire).toString("utf8"));
  assert.deepEqual(decoded, { domain: expected.domain, reasonCode: expected.reason_code });
  const encoded = buf([
    "convert", commonSchema, `--type=${stackType}`,
    "--from=-#format=json", "--to=-#format=binpb",
  ], JSON.stringify(decoded));
  assert.equal(encoded.toString("hex"), expected.wire_hex);
}

const did = JSON.parse(readFileSync(resolve(root, "vectors/did-methods.json"), "utf8"));
let didFailures = 0;
for (const suite of did.suites) {
  for (const invalid of suite.invalid) {
    assert.ok(!Object.hasOwn(invalid, "reason"), "DID vectors must assert the protobuf contract");
    checkReason(invalid.error);
    didFailures += 1;
  }
}
console.log(`Failure mapping: ${ids.size} wire vectors and ${didFailures} DID failures verified.`);
