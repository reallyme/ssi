// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { readReleaseEvidence } from "./read_release_evidence.mjs";
import { parseReleaseEvidence } from "./release_evidence_contract.mjs";

const script = fileURLToPath(new URL("./verify_conformance_bundle.mjs", import.meta.url));

test("accepts only the exact manifest members for the reviewed source", (t) => {
  const directory = mkdtempSync(join(tmpdir(), "conformance-bundle-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const commit = "a".repeat(40);
  const version = "0.9.0";
  const identity = { release: { version }, repository: { name: "reallyme/ssi", commit, dirty: false } };
  const encode = (value) => `${JSON.stringify(value, null, 2)}\n`;
  const generated_at = "2026-01-01T00:00:00.000Z";
  const crypto = { source: "crates.io", package: "reallyme-crypto", version, cargo_lock_sha256: "a".repeat(64) };
  const registry = { source: "crates.io", version };
  const report = encode({
    ...identity, schema: "reallyme.identity.conformance.report.v2", generated_at,
    dependencies: { "reallyme/crypto": crypto, "reallyme-jose": registry, "reallyme-cose": registry },
    specification_sources: [], enabled_formats: [], enabled_algorithms: [],
    requirements: { files: [], applicable: 0, exclusions: 0, ids: [] }, concepts: [],
    positive_tests: [], negative_tests: [], upstream_vectors: [], upstream_execution_results: [],
    conformance_vectors: [], fuzz_status: { status: "test", targets: [] }, mutation_status: "test",
    unsupported_features: [], statements: {
      local_format_validation_tests: "mapped", normative_requirement_tests: "partially-mapped",
      upstream_vectors: "mapped-where-available", eudi_interop_fixtures: "not-certified",
      formal_certification: "not-claimed",
    },
  });
  const write = (file, text) => writeFileSync(join(directory, file), text);
  const names = [
    "identity-core", "jose", "cose", "compression", "did-data-integrity", "keys",
    "sd-jwt", "jwt-vc", "credential", "mdoc", "envelope-profiles", "etsi-eaa",
    "w3c-vc", "x509", "status", "attestations", "vp", "zk-binding",
  ];
  const reports = names.map((name) => ({
    path: `${name}.json`,
    sha256: createHash("sha256").update(report).digest("hex"),
  }));
  const bundle = (members) => encode({
    ...identity,
    schema: "reallyme.ssi.conformance.bundle.v1",
    repository: { ...identity.repository, url: "https://github.com/reallyme/ssi" },
    dependencies: { "reallyme/crypto": crypto }, generated_at,
    classification: "public",
    contains_runtime_data: false,
    reports: members,
  });
  const manifest = bundle(reports);
  write("manifest.json", manifest);
  for (const entry of reports) write(entry.path, report);
  const verify = (revision = commit) => spawnSync(process.execPath, [script, directory, revision, version]);
  const verified = verify();
  assert.equal(verified.status, 0);
  assert.equal(verified.stdout.toString().trim(), createHash("sha256").update(manifest).digest("hex"));
  for (const malformed of [
    manifest.replace("{", '{"contains_runtime_data":true,'),
    manifest.replace("{", String.raw`{"classificati\u006fn":"private",`),
    Buffer.concat([Buffer.of(0xff), Buffer.from(manifest)]),
  ]) {
    write("manifest.json", malformed);
    const result = verify();
    assert.equal(result.status, 1);
    assert.equal(result.stdout.length, 0);
  }
  write("manifest.json", manifest);
  assert.equal(verify("b".repeat(40)).status, 1);

  // A self-consistent subset is still missing reviewed evidence.
  rmSync(join(directory, "identity-core.json"));
  write("manifest.json", bundle(reports.slice(1)));
  assert.equal(verify().status, 1);
  write("identity-core.json", report);
  write("manifest.json", bundle([reports[1], ...reports.slice(1)]));
  assert.equal(verify().status, 1);
  write("manifest.json", manifest);
  write("extra.json", "{}");
  assert.equal(verify().status, 1);
  rmSync(join(directory, "extra.json"));
  // Recompute the listed hash so the duplicate field itself must be rejected.
  const ambiguous = report.replace("{", '{"schema":"unexpected",');
  const hash = (text) => createHash("sha256").update(text).digest("hex");
  write("identity-core.json", ambiguous);
  write("manifest.json", manifest.replace(hash(report), hash(ambiguous)));
  assert.equal(verify().status, 1);
  write("manifest.json", manifest);
  rmSync(join(directory, "identity-core.json"));
  symlinkSync("manifest.json", join(directory, "identity-core.json"));
  assert.equal(verify().status, 1);
  rmSync(join(directory, "identity-core.json"));
  write("identity-core.json", "{}");
  assert.equal(verify().status, 1);
});

test("evidence reads reject replacement links, empty files and oversized records", (t) => {
  const directory = mkdtempSync(join(tmpdir(), "ssi-evidence-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const file = join(directory, "record.json");
  const link = join(directory, "link.json");
  const bytes = Buffer.from('{}\n');
  writeFileSync(file, bytes);
  assert.deepEqual(readReleaseEvidence(file, bytes.length), bytes);
  assert.equal(readReleaseEvidence(file, bytes.length - 1), null);
  symlinkSync(file, link);
  assert.throws(() => readReleaseEvidence(link, bytes.length));
  writeFileSync(file, "");
  assert.equal(readReleaseEvidence(file, bytes.length), null);
});

test("upstream evidence cannot hide a failed execution in a duplicate status", () => {
  const valid = {
    schema: "reallyme.identity.conformance.upstream-results.v1",
    repository: { name: "reallyme/ssi", commit: "a".repeat(40) },
    results: [{ id: "suite", repository: "source", source_commit: "b".repeat(40), package: "fixture",
      version: "1.0.0", cargo_checksum: "c".repeat(64), command: [], status: "passed", mapped_tests: [] }],
  };
  const bytes = Buffer.from(`${JSON.stringify(valid, null, 2)}\n`);
  assert.deepEqual(parseReleaseEvidence("UpstreamResults", bytes), valid);
  const duplicate = Buffer.from(bytes.toString().replace('"status":', String.raw`"stat\u0075s":"failed","status":`));
  assert.deepEqual(JSON.parse(duplicate), valid);
  assert.equal(parseReleaseEvidence("UpstreamResults", duplicate), null);
  assert.equal(parseReleaseEvidence("UpstreamResults", Buffer.from("[".repeat(20_000) + "]".repeat(20_000))), null);
});
