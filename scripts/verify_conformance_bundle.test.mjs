// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("./verify_conformance_bundle.mjs", import.meta.url));

test("accepts only the exact manifest members for the reviewed source", (t) => {
  const directory = mkdtempSync(join(tmpdir(), "conformance-bundle-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const commit = "a".repeat(40);
  const version = "0.9.0";
  const identity = { release: { version }, repository: { name: "reallyme/ssi", commit, dirty: false } };
  const report = JSON.stringify({ ...identity, schema: "reallyme.identity.conformance.report.v2" });
  const write = (file, text) => writeFileSync(join(directory, file), text);
  write("manifest.json", JSON.stringify({
    ...identity,
    schema: "reallyme.ssi.conformance.bundle.v1",
    classification: "public",
    contains_runtime_data: false,
    reports: [{ path: "report.json", sha256: createHash("sha256").update(report).digest("hex") }],
  }));
  write("report.json", report);
  const verify = (revision = commit) => spawnSync(process.execPath, [script, directory, revision, version]);
  assert.equal(verify().status, 0);
  assert.equal(verify("b".repeat(40)).status, 1);

  write("extra.json", "{}");
  assert.equal(verify().status, 1);
  rmSync(join(directory, "extra.json"));
  write("report.json", "{}");
  assert.equal(verify().status, 1);
});
