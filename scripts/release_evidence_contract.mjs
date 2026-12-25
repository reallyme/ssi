// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { contractData } from "./architecture/contract-data.mjs";
import { descriptorIndex } from "./architecture/proto.mjs";

const schemaRoot = fileURLToPath(new URL("../crates/proto/tools/release/", import.meta.url));
const inventory = "ssi.release.v1";
const versions = new Map([
  ["UpstreamResults", "reallyme.identity.conformance.upstream-results.v1"],
  ["ConformanceReport", "reallyme.identity.conformance.report.v2"],
  ["ConformanceBundle", "reallyme.ssi.conformance.bundle.v1"],
  ["CratesPreflight", "reallyme.ssi.crates_preflight.v3"],
  ["PublicationLedger", "reallyme.ssi.crates-publication-ledger.v1"],
]);
const maxBytes = 8 * 1024 * 1024;
let messages;

class ReleaseEvidenceError extends Error {
  constructor(code) {
    super(code);
    this.name = "ReleaseEvidenceError";
    this.code = code;
  }
}

function invalid() {
  throw new ReleaseEvidenceError("invalid-release-evidence");
}

function descriptors() {
  if (messages) return messages;
  // Never forward the publication token or GitHub credentials to the compiler.
  const result = spawnSync("buf", [
    "build", ".", "--as-file-descriptor-set", "--exclude-source-info", "-o", "-#format=json",
  ], { cwd: schemaRoot, env: { PATH: process.env.PATH }, encoding: "utf8", timeout: 15_000, maxBuffer: 1024 * 1024 });
  if (result.error || result.status !== 0) throw new ReleaseEvidenceError("descriptor-build-failed");
  const set = parseDocument(result.stdout);
  if (set.file?.length !== 1 || set.file[0].package !== inventory ||
      set.file[0].name !== "ssi/release/v1/evidence.proto") invalid();
  messages = descriptorIndex(set, [set.file[0].name]).messages;
  return messages;
}

function parseDocument(text) {
  try {
    return JSON.parse(text);
  } catch {
    // JSON syntax exceptions may contain untrusted release data.
    invalid();
  }
}

function scalar(field, value, depth) {
  switch (field.type) {
    case "TYPE_MESSAGE":
      return validate(field.typeName.slice(1), value, depth + 1);
    case "TYPE_STRING":
      if (typeof value !== "string" || !value.isWellFormed()) invalid();
      break;
    case "TYPE_BOOL":
      if (typeof value !== "boolean") invalid();
      break;
    case "TYPE_UINT32":
      if (!Number.isInteger(value) || value < 0 || value > 0xffff_ffff) invalid();
      break;
    case "TYPE_UINT64":
      // The existing receipt carries numeric GitHub IDs. Never round a run
      // identifier or change its signed representation to a decimal string.
      if (!Number.isSafeInteger(value) || value < 0) invalid();
      break;
    default:
      invalid();
  }
}

function validate(name, record, depth) {
  if (depth > 8 || !record || Object.getPrototypeOf(record) !== Object.prototype) invalid();
  const fields = descriptors().get(name)?.field;
  if (!fields || Object.keys(record).some((key) => !fields.some((f) => f.jsonName === key))) invalid();
  const selected = new Set();
  for (const field of fields) {
    const key = field.jsonName;
    const choice = field.oneofIndex !== undefined && !field.proto3Optional;
    if (!Object.hasOwn(record, key)) {
      if (choice) continue;
      if (name === "ssi.release.v1.UpstreamVector" && key === "test_names" &&
          Object.hasOwn(record, "local_equivalent")) continue;
      invalid();
    }
    if (choice) {
      if (selected.has(field.oneofIndex)) invalid();
      selected.add(field.oneofIndex);
    }
    const value = record[key];
    if (name === "ssi.release.v1.PublishedCrate" && key === "archive_sha256") {
      if (["attempting", "pending"].includes(record.state) && value === null) continue;
      if (!["published", "verified_existing"].includes(record.state) ||
          typeof value !== "string" || !/^[a-f0-9]{64}$/u.test(value)) invalid();
    }
    if (field.label === "LABEL_REPEATED") {
      if (!Array.isArray(value)) invalid();
      for (const item of value) scalar(field, item, depth);
    } else {
      scalar(field, value, depth);
    }
  }
  for (const field of fields) {
    if (field.oneofIndex !== undefined && !field.proto3Optional && !selected.has(field.oneofIndex)) invalid();
  }
}

// This is a projection of the historical JSON artifacts. Preserve their exact
// key order, explicit defaults, indentation and final newline for attestation.
export function evidenceBytes(kind, input) {
  const record = contractData(input, invalid);
  if (!versions.has(kind) || record?.schema !== versions.get(kind)) invalid();
  validate(`${inventory}.${kind}`, record, 0);
  const bytes = Buffer.from(`${JSON.stringify(record, null, 2)}\n`);
  if (bytes.length > maxBytes) invalid();
  return bytes;
}

export function parseReleaseEvidence(kind, bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length > maxBytes) return null;
  try {
    const record = parseDocument(bytes.toString("utf8"));
    // Duplicate keys, escaped aliases, malformed UTF-8 and lossy numeric
    // conversions cannot reproduce the trusted writer's original bytes.
    return bytes.equals(evidenceBytes(kind, record)) ? record : null;
  } catch (error) {
    if (error instanceof ReleaseEvidenceError) return null;
    throw error;
  }
}
