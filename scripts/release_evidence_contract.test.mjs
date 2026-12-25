// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { evidenceBytes, parseReleaseEvidence } from "./release_evidence_contract.mjs";
import { completedPublication } from "./verify_publication_ledger.mjs";

const sha = "d".repeat(40);
const version = "0.10.0";
const digest = (bytes) => createHash("sha256").update(bytes).digest("hex");
const encode = (value) => Buffer.from(`${JSON.stringify(value, null, 2)}\n`);
const receipt = {
  schema: "reallyme.ssi.crates_preflight.v3", repository: "reallyme/ssi",
  workflow: "crates-package-preflight.yml", run_id: 9876543210, run_attempt: 1,
  rust_ci_run_id: 12345678901, release_sha: sha, version, conformance_manifest_sha256: "c".repeat(64),
};

test("existing receipt bytes retain exact numeric IDs, spelling and presence", () => {
  const bytes = encode(receipt);
  assert.deepEqual(evidenceBytes("CratesPreflight", receipt), bytes);
  assert.deepEqual(parseReleaseEvidence("CratesPreflight", bytes), receipt);
  assert.equal(parseReleaseEvidence("UpstreamResults", bytes), null);
  for (const change of [
    { extra: false }, { version: undefined }, { repository: "\ud800" }, { run_id: "1" },
    { run_id: Number.MAX_SAFE_INTEGER + 1 }, { run_attempt: 2 ** 32 }, { run_attempt: -1 },
    { releaseSha: sha, release_sha: undefined }, { run_attempt: 1.5 }, { run_id: null },
  ]) {
    const record = { ...receipt, ...change };
    assert.throws(() => evidenceBytes("CratesPreflight", record), { code: "invalid-release-evidence" });
    assert.equal(parseReleaseEvidence("CratesPreflight", encode(record)), null);
  }
});

test("a changed descriptor cannot silently reuse the old release writer", (t) => {
  const root = mkdtempSync(join(tmpdir(), "release-descriptor-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const schema = "crates/proto/tools/release/ssi/release/v1/evidence.proto";
  for (const path of [schema, "scripts/release_evidence_contract.mjs", "scripts/architecture/contract-data.mjs", "scripts/architecture/proto.mjs"]) {
    cpSync(new URL(`../${path}`, import.meta.url), join(root, path));
  }
  const probe = `
    import {evidenceBytes} from "./scripts/release_evidence_contract.mjs";
    try { evidenceBytes("CratesPreflight", ${JSON.stringify(receipt)}); }
    catch (error) { if(error.code !== "invalid-release-evidence") throw error; process.exitCode = 2; }
  `;
  const check = () => spawnSync(process.execPath, ["--input-type=module", "-e", probe], { cwd: root });
  assert.equal(check().status, 0);
  const path = join(root, schema);
  const original = readFileSync(path, "utf8");
  for (const modified of [
    original.replace('json_name = "run_id"', 'json_name = "other_id"'),
    original.replace("uint64 run_id", "string run_id"),
    original.replace("message CratesPreflight {", "message CratesPreflight { bool added = 10;"),
  ]) {
    writeFileSync(path, modified);
    assert.equal(check().status, 2);
  }
});

function publication() {
  return {
    schema: "reallyme.ssi.crates-publication-ledger.v1", repository: "reallyme/ssi",
    source_commit: sha, release_version: version, state: "completed",
    crates: Array.from({ length: 36 }, (_, index) => ({
      name: `reallyme-fixture-${index}`, version, publish_order: index,
      state: "published", archive_sha256: "e".repeat(64), source_commit: sha,
    })),
  };
}

test("only complete, byte-bound publication evidence can reach finalization", () => {
  const ledger = publication();
  const bytes = encode(ledger);
  assert.deepEqual(evidenceBytes("PublicationLedger", ledger), bytes);
  assert.deepEqual(completedPublication(bytes, digest(bytes), sha, version), ledger);
  assert.equal(completedPublication(bytes, "a".repeat(64), sha, version), null);
  assert.equal(completedPublication(bytes, digest(bytes), "a".repeat(40), version), null);
  for (const change of [
    (item) => item.crates.pop(),
    (item) => { item.crates[1].name = item.crates[0].name; },
    (item) => { item.crates[0].publish_order = 2; },
    (item) => { item.crates[0].archive_sha256 = null; },
    (item) => { item.crates[0].name = "untrusted](url)"; },
    (item) => { item.crates[0].source_commit = "a".repeat(40); },
    (item) => { item.crates[0].version = "0.9.0"; },
    (item) => { item.crates[0].unexpected = 1; },
    (item) => { item.crates[1] = { ...item.crates[1], state: "pending", archive_sha256: null }; },
  ]) {
    const record = publication();
    change(record);
    const modified = encode(record);
    assert.equal(completedPublication(modified, digest(modified), sha, version), null);
  }
});

test("partial recovery evidence retains explicit null and cannot authorize completion", () => {
  const ledger = publication();
  ledger.state = "in_progress";
  const current = ledger.crates.at(-1);
  current.state = "attempting";
  current.archive_sha256 = null;
  const bytes = evidenceBytes("PublicationLedger", ledger);
  assert.deepEqual(parseReleaseEvidence("PublicationLedger", bytes), ledger);
  assert.equal(completedPublication(bytes, digest(bytes), sha, version), null);
  delete current.archive_sha256;
  assert.equal(parseReleaseEvidence("PublicationLedger", encode(ledger)), null);
});

test("hidden fields, accessors and serialization hooks cannot rewrite validated evidence", () => {
  let called = false;
  const hook = () => { called = true; return receipt; };
  for (const change of [
    (item) => Object.defineProperty(item, "toJSON", { value: hook }),
    (item) => Object.defineProperty(item.crates, "toJSON", { value: hook }),
    (item) => Object.defineProperty(item.crates[0], "state", { get: hook }),
    (item) => Object.defineProperty(item.crates[0], "name", { enumerable: false }),
    (item) => Object.defineProperty(item.crates, "0", { get: hook }),
    (item) => { delete item.crates[0]; },
    (item) => { item.crates[0] = new Proxy(item.crates[0], { get: hook }); },
    (item) => { item.crates[0].name = item; },
  ]) {
    const record = publication();
    change(record);
    assert.throws(() => evidenceBytes("PublicationLedger", record), { code: "invalid-release-evidence" });
    assert.equal(called, false);
  }
});
