// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { createHash } from "node:crypto";

const ENUM_DOMAIN_OPTION = "[identity.json.legacy.v1.legacy_enum_domain]";
const JSON_NAME_OPTION = "[identity.json.legacy.v1.legacy_json_name]";
const SERDE_ENUM_OPTION = "[identity.json.legacy.v1.legacy_serde_enum]";
const SERDE_INDEX_OPTION = "[identity.json.legacy.v1.legacy_serde_index]";
const SERDE_NAME_OPTION = "[identity.json.legacy.v1.legacy_serde_name]";
const MAX_ENTRIES_OPTION = "[identity.json.legacy.v1.legacy_serde_max_entries]";
const CRYPTO_ALGORITHM_OPTION = "[identity.json.legacy.v1.legacy_crypto_algorithm]";
const MAX_SCHEMA_ENUM_LIST_ENTRIES = 1024;

export function descriptorIndex(descriptors, ownedFiles) {
  const files = new Map(descriptors.file.map((file) => [file.name, file]));
  const messages = new Map();
  const enums = new Map();
  const fields = new Map();
  function visit(message, prefix, file) {
    const name = `${prefix}.${message.name}`;
    messages.set(name, message);
    for (const field of message.field ?? []) fields.set(`${name}.${field.name}`, { ...field, file });
    for (const enumeration of message.enumType ?? []) enums.set(`${name}.${enumeration.name}`, enumeration);
    for (const nested of message.nestedType ?? []) visit(nested, name, file);
  }
  for (const file of descriptors.file) {
    for (const enumeration of file.enumType ?? []) enums.set(`${file.package}.${enumeration.name}`, enumeration);
    for (const message of file.messageType ?? []) visit(message, file.package, file.name);
  }
  for (const field of fields.values()) {
    const domain = field.options?.[ENUM_DOMAIN_OPTION] ??
      (field.type === "TYPE_ENUM" && field.options?.[SERDE_ENUM_OPTION] === true ? field.typeName?.replace(/^\./u, "") : undefined);
    if (domain !== undefined) {
      field.legacyValueDomain = domain;
      field.legacyEnumValues = enums.get(domain)?.value?.map((value) =>
        [value.name, value.number ?? 0, value.options?.[JSON_NAME_OPTION] ?? null,
          value.options?.[SERDE_INDEX_OPTION] ?? null, value.options?.[CRYPTO_ALGORITHM_OPTION] ?? null]);
      field.legacyEnumContainerName = enums.get(domain)?.options?.[SERDE_NAME_OPTION] ?? null;
    }
  }
  return { files, messages, enums, fields, ownedFiles: new Set(ownedFiles) };
}

export function fieldFingerprint(field) {
  // Wire identity and the value domain matter; source line numbers and
  // descriptor serialization order do not.
  const value = [field.number, field.type, field.typeName ?? null, field.label, field.jsonName, field.oneofIndex ?? null, field.proto3Optional ?? false];
  const domain = field.legacyValueDomain ?? field.options?.[ENUM_DOMAIN_OPTION];
  if (domain !== undefined) value.push(domain, field.legacyEnumValues ?? null,
    field.legacyEnumContainerName ?? null, field.options?.[SERDE_ENUM_OPTION] ?? false,
    field.options?.[MAX_ENTRIES_OPTION] ?? null);
  for (const option of ["legacy_serde_skip_empty", "legacy_serde_skip_false", "legacy_serde_flatten", "legacy_serde_skip_unset"]) {
    const key = `[identity.json.legacy.v1.${option}]`;
    if (field.options?.[key] !== undefined) value.push(key, field.options[key]);
  }
  return createHash("sha256").update(JSON.stringify(value)).digest("hex");
}

function validLegacyDomain(index, field) {
  const domain = field.legacyValueDomain ?? field.options?.[ENUM_DOMAIN_OPTION];
  if (typeof domain !== "string" || !index.enums.has(domain)) return false;
  const values = index.enums.get(domain).value ?? [];
  const labels = new Set();
  const numbers = new Set();
  const indices = new Set();
  const serde = field.options?.[SERDE_ENUM_OPTION] === true;
  if (serde && field.label === "LABEL_REPEATED" &&
      (!Number.isInteger(field.options?.[MAX_ENTRIES_OPTION]) || field.options[MAX_ENTRIES_OPTION] <= 0 ||
        field.options[MAX_ENTRIES_OPTION] > MAX_SCHEMA_ENUM_LIST_ENTRIES)) return false;
  for (const value of values) {
    const number = value.number ?? 0;
    if (!Number.isInteger(number) || numbers.has(number)) return false;
    numbers.add(number);
    const label = value.options?.[JSON_NAME_OPTION];
    if (number === 0 && label === undefined) continue;
    if (typeof label !== "string" || !label.length || Buffer.byteLength(label) > 256 || labels.has(label)) return false;
    labels.add(label);
    if (serde) {
      const ordinal = value.options?.[SERDE_INDEX_OPTION];
      if (!Number.isInteger(ordinal) || ordinal < 0 || indices.has(ordinal)) return false;
      indices.add(ordinal);
    }
  }
  return numbers.has(0) && labels.size > 0;
}

export function protoFindings(index, repositoryFiles, policy) {
  const findings = [];
  const available = new Set(repositoryFiles);
  const packages = new Set();
  for (const path of index.ownedFiles) {
    const file = index.files.get(path);
    if (!file) {
      findings.push({ rule: "schema-coverage", path, symbol: path, reason: "missing-descriptor" });
      continue;
    }
    // Options customize other messages at generation time. A file defining
    // only descriptor options contributes no runtime Rust module.
    const optionsOnly = file.extension?.length && !file.messageType?.length &&
      !file.enumType?.length && !file.service?.length &&
      file.extension.every(({ extendee }) => /^\.google\.protobuf\.[A-Za-z]+Options$/u.test(extendee));
    if (!optionsOnly) packages.add(file.package);
    if (file.service?.length) findings.push({ rule: "schema-ownership", path, symbol: file.package, reason: "service-in-neutral-schema" });
  }
  for (const name of packages) {
    const owner = name === "identity.keys.v1" ? "crates/keys/src/generated" : "crates/proto/src/generated/buffa";
    const path = `${owner}/${name}.mod.rs`;
    if (!available.has(path)) findings.push({ rule: "schema-coverage", path, symbol: name, reason: "missing-generated-package" });
  }
  const permitted = new Set([...packages, "meid.did.v1"]);
  for (const path of repositoryFiles.filter((path) => path.startsWith("crates/proto/src/generated/buffa/") && path.endsWith(".mod.rs"))) {
    const name = path.split("/").at(-1).slice(0, -".mod.rs".length);
    if (!permitted.has(name) || name === "identity.keys.v1") findings.push({ rule: "schema-ownership", path, symbol: name, reason: "foreign-generated-package" });
  }
  const records = new Map(policy.strings.map((record) => [record.field, record]));
  if (records.size !== policy.strings.length) findings.push({ rule: "field-policy", path: "contracts/architecture/fields.json", symbol: "strings", reason: "duplicate-record" });
  for (const [name, field] of index.fields) {
    if (!index.ownedFiles.has(field.file) || field.type !== "TYPE_STRING") continue;
    const record = records.get(name);
    if (record?.semantics === "closed") {
      // A scalar projection is explicit schema data, not an adjacent unused
      // enum. Retaining the original string wire type preserves existing frames.
      if (!validLegacyDomain(index, field) || record.fingerprint !== fieldFingerprint(field) || !record.rationale) {
        findings.push({ rule: "string-value-contract", path: `crates/proto/proto/${field.file}`, symbol: name, reason: "closed-values-require-schema-enum" });
      }
      records.delete(name);
      continue;
    }
    if (!record || record.fingerprint !== fieldFingerprint(field) || !["text", "external-vocabulary"].includes(record.semantics) || !record.rationale) {
      findings.push({ rule: "string-value-contract", path: `crates/proto/proto/${field.file}`, symbol: name, reason: "unclassified-or-changed-string-field" });
    }
    records.delete(name);
  }
  for (const [name] of records) findings.push({ rule: "field-policy", path: "contracts/architecture/fields.json", symbol: name, reason: "stale-string-record" });
  for (const binding of policy.enums) {
    const field = index.fields.get(binding.field);
    const target = binding.enum;
    const type = index.enums.has(target) ? "TYPE_ENUM" : index.messages.has(target) ? "TYPE_MESSAGE" : null;
    let valid = binding.legacy === true
      ? field?.type === "TYPE_STRING" && field.options?.[ENUM_DOMAIN_OPTION] === target && validLegacyDomain(index, field)
      : type && field?.type === type && field.typeName === "." + target;
    if (field?.type === "TYPE_ENUM" && field.options?.[SERDE_ENUM_OPTION] === true) {
      valid = valid && validLegacyDomain(index, field);
    }
    if (binding.fingerprint !== undefined && field && binding.fingerprint !== fieldFingerprint(field)) valid = false;
    if (binding.canonicalAlgorithm !== undefined) {
      const canonical = index.messages.get(binding.canonicalAlgorithm);
      const identities = new Set();
      for (const value of index.enums.get(target)?.value ?? []) {
        if ((value.number ?? 0) === 0) continue;
        const identity = value.options?.[CRYPTO_ALGORITHM_OPTION];
        const entries = identity !== null && typeof identity === "object" && !Array.isArray(identity) ? Object.entries(identity) : [];
        const [member, label] = entries[0] ?? [];
        const contract = canonical?.field?.find((field) => (field.name === member || field.jsonName === member) && field.type === "TYPE_ENUM");
        const enumeration = index.enums.get(contract?.typeName?.replace(/^\./u, ""));
        const known = enumeration?.value?.find((value) => value.name === label && (value.number ?? 0) !== 0);
        const key = JSON.stringify(identity);
        if (entries.length !== 1 || !known || identities.has(key)) valid = false;
        identities.add(key);
      }
      if (!canonical) valid = false;
    }
    if (!valid) findings.push({ rule: "enum-value-contract", path: field ? "crates/proto/proto/" + field.file : "contracts/architecture/fields.json", symbol: binding.field, reason: "schema-value-contract-required" });
  }
  // A shared enum's simple name must have exactly one owner. References may
  // cross packages; copying its declaration is never a compatibility adapter.
  for (const name of policy.uniqueEnums) {
    const owners = [...index.enums.keys()].filter((key) => key.split(".").at(-1) === name);
    if (owners.length !== 1) findings.push({ rule: "duplicate-value-contract", path: "crates/proto/proto", symbol: name, reason: "shared-enum-owner-count" });
  }
  return findings;
}
