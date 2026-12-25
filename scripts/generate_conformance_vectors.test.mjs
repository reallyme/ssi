// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const source = fileURLToPath(new URL("../vectors/", import.meta.url));
const generator = new URL("./generate_conformance_vectors.mjs", import.meta.url);

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), "ssi-vector-regeneration-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const vectors = join(root, "vectors");
  const script = join(root, "scripts/generate_conformance_vectors.mjs");
  mkdirSync(join(root, "scripts"));
  cpSync(generator, script);
  cpSync(source, vectors, { recursive: true });
  // Never pick up a developer's external vector directories.
  const run = () => spawnSync(process.execPath, [script], { cwd: root, env: {}, encoding: "utf8" });
  return { root, vectors, run };
}

test("importing the vector command cannot write evidence", (t) => {
  const { root, vectors } = fixture(t);
  const manifest = join(vectors, "manifest.json");
  rmSync(manifest);
  const result = spawnSync(process.execPath, [
    "--input-type=module", "--eval", 'import "./scripts/generate_conformance_vectors.mjs";',
  ], { cwd: root, env: {}, encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, "");
  assert.throws(() => readFileSync(manifest), { code: "ENOENT" });
});

test("regeneration reproduces the entire inventory and every generated vector byte", (t) => {
  const { vectors, run } = fixture(t);
  const outputs = ["manifest.json", "sd-jwt-compact.json", "sd-jwt-json-serialization.json",
    "jwe-compact.json", "jwk-thumbprint.json", "mdoc-issuer-signed.json", "resource-limits.json"];
  // Removing the outputs makes a skipped writer observable.
  for (const path of outputs) rmSync(join(vectors, path));
  const result = run();
  assert.equal(result.status, 0, result.stderr);
  for (const path of outputs) {
    assert.ok(readFileSync(join(vectors, path)).equals(readFileSync(join(source, path))), path);
  }
});

for (const [name, path, change, reason] of [
  ["missing TSL coverage", "x509-trust-policy.json",
    (text) => text.replace('"tsl_policy_cases"', '"other"'), "missing-case-list"],
  ["empty certificate coverage", "x509-trust-policy.json",
    () => '{"certificate_policy_cases":[],"tsl_policy_cases":[{}]}', "missing-case-list"],
  ["unaccounted wire case", "protocol-wire-formats.json",
    (text) => text.replace("{", '{"new_case":{},'), "unknown-wire-case"],
  ["missing wire case", "protocol-wire-formats.json",
    (text) => text.replace('"contact_cbor"', '"other"'), "missing-wire-case"],
  ["modified line-wrapped input", "ietf-sd-jwt/json_serialization_general/sd_jwt_presentation.json",
    (text) => text + " ", "invalid-vector-json"],
  ["malformed expected claims", "sd-jwt-rfc9901/complex_eidas.json",
    () => '{"name":"untrusted\ninput"}', "invalid-vector-json"],
  ["escaping filename", "sd-jwt-rfc9901/manifest.json",
    () => '{"vectors":["../status-list.json"]}', "invalid-vector-filename"],
  ["duplicate entries", "sd-jwt-rfc9901/manifest.json",
    () => '{"vectors":["complex_eidas.json","complex_eidas.json"]}', "invalid-vector-manifest"],
  ["invalid UTF-8", "sd-jwt-rfc9901/complex_eidas.json",
    () => Buffer.from([0x22, 0xff, 0x22]), "invalid-vector-encoding"],
]) {
  test(`vector generation rejects ${name} before writing evidence`, (t) => {
    const { vectors, run } = fixture(t);
    const file = join(vectors, path);
    writeFileSync(file, change(readFileSync(file, "utf8")));
    rmSync(join(vectors, "manifest.json"));
    const result = run();
    assert.equal(result.status, 1);
    assert.ok(result.stderr.includes(`VectorInputError: ${reason}`));
    assert.doesNotMatch(result.stderr, /untrusted/u);
    assert.throws(() => readFileSync(join(vectors, "manifest.json")), { code: "ENOENT" });
  });
}
