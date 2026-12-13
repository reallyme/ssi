// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { createHash } from "node:crypto";
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const manifestName = "manifest.json";
const maximumMembers = 32;
const maximumFileBytes = 8 * 1024 * 1024;
const reportName = /^[a-z][a-z0-9-]{0,95}\.json$/u;

function inspectBundle(directory, commit, version) {
  if (!/^[a-f0-9]{40}$/u.test(commit) || !/^\d+\.\d+\.\d+$/u.test(version) ||
      !lstatSync(directory).isDirectory()) return false;

  const files = readdirSync(directory, { withFileTypes: true });
  if (files.length < 2 || files.length > maximumMembers ||
      files.some((file) => !file.isFile() || !reportName.test(file.name))) return false;

  const members = new Set(files.map((file) => file.name));
  if (!members.delete(manifestName)) return false;

  const readMember = (name) => {
    const path = join(directory, name);
    const stat = lstatSync(path);
    if (!stat.isFile() || stat.size === 0 || stat.size > maximumFileBytes) {
      throw new RangeError("invalid conformance member size or type");
    }
    return readFileSync(path);
  };
  const identifiesSource = (record) => record?.repository?.name === "reallyme/ssi" &&
    record.repository.commit === commit && record.repository.dirty === false &&
    record.release?.version === version;

  const manifest = JSON.parse(readMember(manifestName));
  if (!identifiesSource(manifest) || manifest.schema !== "reallyme.ssi.conformance.bundle.v1" ||
      manifest.classification !== "public" || manifest.contains_runtime_data !== false ||
      !Array.isArray(manifest.reports) || manifest.reports.length !== members.size) return false;

  for (const entry of manifest.reports) {
    if (typeof entry?.path !== "string" || !members.delete(entry.path)) return false;
    const bytes = readMember(entry.path);
    if (entry.sha256 !== createHash("sha256").update(bytes).digest("hex")) return false;
    const report = JSON.parse(bytes);
    if (!identifiesSource(report) || report.schema !== "reallyme.identity.conformance.report.v2") return false;
  }
  return members.size === 0;
}

const [directory, commit, version, ...extra] = process.argv.slice(2);
let valid = false;
try {
  valid = extra.length === 0 && Boolean(directory && commit && version) && inspectBundle(directory, commit, version);
} catch {
  // The path and JSON contents may include private source or runner details.
}
if (!valid) {
  process.stderr.write("Conformance bundle does not match the reviewed release.\n");
  process.exitCode = 1;
}
