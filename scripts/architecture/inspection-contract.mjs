// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { contractData } from "./contract-data.mjs";
import { descriptorIndex } from "./proto.mjs";

const schemaRoot = fileURLToPath(new URL("../../crates/proto/tools/inspection/", import.meta.url));
const inventory = "ssi.inspection.v1";
let contract;

function invalid() {
  // Field values can contain entire source files. Never include them in errors.
  throw new TypeError("architecture syntax inspection failed: invalid protocol data");
}

function descriptors() {
  if (contract) return contract;
  const result = spawnSync("buf", [
    "build", ".", "--as-file-descriptor-set", "--exclude-source-info", "-o", "-#format=json",
  ], { cwd: schemaRoot, encoding: "utf8", timeout: 15_000, maxBuffer: 1024 * 1024 });
  if (result.error || result.status !== 0) {
    throw new TypeError("architecture syntax inspection failed: cannot build inspection descriptor");
  }
  const set = parseDocument(result.stdout);
  if (set.file?.length !== 1 || set.file[0].package !== inventory ||
      set.file[0].name !== "ssi/inspection/v1/syntax.proto") invalid();
  contract = descriptorIndex(set, [set.file[0].name]);
  return contract;
}

// Only the canonical ProtoJSON subset emitted by the inspector is allowed.
// Reject unknown members and explicit nulls rather than treating them as absent.
function scalar(field, value, depth) {
  switch (field.type) {
    case "TYPE_MESSAGE":
      return validate(field.typeName.slice(1), value, depth + 1);
    case "TYPE_ENUM": {
      const choices = descriptors().enums.get(field.typeName.slice(1))?.value;
      if (!choices?.some((choice) => choice.name === value && choice.number > 0)) invalid();
      break;
    }
    case "TYPE_UINT32":
      if (!Number.isInteger(value) || value < 0 || value > 0xffff_ffff) invalid();
      break;
    case "TYPE_BOOL":
      if (typeof value !== "boolean") invalid();
      break;
    case "TYPE_STRING":
      if (typeof value !== "string" || !value.isWellFormed()) invalid();
      break;
    default:
      invalid();
  }
  return value;
}

function validate(name, record, depth = 0) {
  if (depth > 4 || !record || Object.getPrototypeOf(record) !== Object.prototype) invalid();
  const fields = descriptors().messages.get(name)?.field;
  if (!fields || Object.keys(record).some((key) => !fields.some((field) => field.jsonName === key))) invalid();
  for (const field of fields) {
    const key = field.jsonName;
    const repeated = field.label === "LABEL_REPEATED";
    if (!Object.hasOwn(record, key)) {
      // Every submitted source must have a path and explicit source presence.
      if (name === "ssi.inspection.v1.Source") invalid();
      if (field.proto3Optional) continue;
      if (repeated) record[key] = [];
      else if (field.type === "TYPE_STRING") record[key] = "";
      else if (field.type === "TYPE_BOOL") record[key] = false;
      else if (field.type === "TYPE_UINT32") record[key] = 0;
      else invalid();
    }
    if (repeated) {
      if (!Array.isArray(record[key])) invalid();
      for (const item of record[key]) scalar(field, item, depth);
    } else {
      scalar(field, record[key], depth);
    }
  }
  return record;
}

export function encodeInventory(rust, manifests) {
  const input = contractData({ rust, manifests }, invalid);
  if (!Array.isArray(input.rust) || !Array.isArray(input.manifests)) invalid();
  input.rustCount = input.rust.length;
  input.manifestCount = input.manifests.length;
  return JSON.stringify(validate(`${inventory}.Input`, input));
}

function parseDocument(text) {
  try {
    return JSON.parse(text);
  } catch {
    invalid();
  }
}

export function decodeFacts(bytes) {
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    invalid();
  }
  const facts = parseDocument(text);
  // The pinned Rust writer emits compact objects with string field names and
  // only uint32 numbers. Demand its exact JSON spelling before adding defaults.
  // A parse that discarded a member (even an escaped alias) cannot round-trip.
  let encoded;
  try {
    encoded = JSON.stringify(facts);
  } catch {
    // Excessively deep untrusted input can exhaust the serializer's stack.
    invalid();
  }
  if (encoded !== text) invalid();
  return validate(`${inventory}.Output`, facts);
}

// Cargo and its subprocesses can include source excerpts in diagnostics.
// Only known parser failures may affect the reported reason.
export function inspectionFailure(stderr) {
  const message = stderr?.toString("utf8").trim() ?? "";
  if (message === "architecture inspection failed: input limit") {
    return new TypeError("architecture syntax inspection failed: input limit");
  }
  if (/^architecture inspection failed: invalid Rust source at input index [0-9]{1,10}$/u.test(message)) {
    return new TypeError("architecture syntax inspection failed: invalid Rust");
  }
  if (/^architecture inspection failed: invalid TOML at input index [0-9]{1,10}$/u.test(message)) {
    return new TypeError("architecture syntax inspection failed: invalid TOML");
  }
  return new TypeError("architecture syntax inspection failed");
}
