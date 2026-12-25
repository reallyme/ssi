// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { createHash } from "node:crypto";
import { lstatSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { readReleaseEvidence } from "./read_release_evidence.mjs";
import { parseReleaseEvidence } from "./release_evidence_contract.mjs";

const manifestName = "manifest.json";
const maximumFileBytes = 8 * 1024 * 1024;
// The reviewed report inventory is independent of the downloaded manifest.
// A generator regression must not silently drop an entire protocol.
const requiredReports = new Set([
  "identity-core", "jose", "cose", "compression", "did-data-integrity", "keys",
  "sd-jwt", "jwt-vc", "credential", "mdoc", "envelope-profiles", "etsi-eaa",
  "w3c-vc", "x509", "status", "attestations", "vp", "zk-binding",
].map((name) => `${name}.json`));

function inspectBundle(directory, commit, version) {
  if (!/^[a-f0-9]{40}$/u.test(commit) || !/^\d+\.\d+\.\d+$/u.test(version) ||
      !lstatSync(directory).isDirectory()) return false;

  const files = readdirSync(directory, { withFileTypes: true });
  if (files.length !== requiredReports.size + 1 ||
      files.some((file) => !file.isFile() || (file.name !== manifestName && !requiredReports.has(file.name)))) return false;

  const members = new Set(files.map((file) => file.name));
  if (!members.delete(manifestName)) return false;

  const readMember = (name) => readReleaseEvidence(join(directory, name), maximumFileBytes);
  const identifiesSource = (record) => record?.repository?.name === "reallyme/ssi" &&
    record.repository.commit === commit && record.repository.dirty === false &&
    record.release?.version === version;

  const manifestBytes = readMember(manifestName);
  const manifest = parseReleaseEvidence("ConformanceBundle", manifestBytes);
  if (!identifiesSource(manifest) || manifest.schema !== "reallyme.ssi.conformance.bundle.v1" ||
      manifest.classification !== "public" || manifest.contains_runtime_data !== false ||
      !Array.isArray(manifest.reports) || manifest.reports.length !== members.size) return false;

  for (const entry of manifest.reports) {
    if (typeof entry?.path !== "string" || !members.delete(entry.path)) return false;
    const bytes = readMember(entry.path);
    if (!bytes || entry.sha256 !== createHash("sha256").update(bytes).digest("hex")) return false;
    const report = parseReleaseEvidence("ConformanceReport", bytes);
    if (!identifiesSource(report) || report.schema !== "reallyme.identity.conformance.report.v2") return false;
  }
  return members.size === 0 && createHash("sha256").update(manifestBytes).digest("hex");
}

const [directory, commit, version, ...extra] = process.argv.slice(2);
let digest;
try {
  digest = extra.length === 0 && Boolean(directory && commit && version) && inspectBundle(directory, commit, version);
} catch {
  // The path and JSON contents may include private source or runner details.
}
if (!digest) {
  process.stderr.write("Conformance bundle does not match the reviewed release.\n");
  process.exitCode = 1;
} else {
  process.stdout.write(`${digest}\n`);
}
