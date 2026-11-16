#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const protoRoot = join(root, "crates/proto/proto");
const generator = readFileSync(join(root, "buf.gen.yaml"), "utf8");
const guardedMessages = [...generator.matchAll(/^\s*- zeroize_in=(\.[\w.]+)\s*$/gmu)]
  .map((match) => match[1]);
const legacyGenerator = readFileSync(
  join(root, "crates/proto/tools/generate_legacy_projections.rs"),
  "utf8",
);
const legacyGuardedPackages = /\.zeroize_in\(&\[([\w,\s]+)\]\)/u.exec(legacyGenerator)?.[1]
  .split(",").map((name) => name.trim()) ?? [];
for (const [, name, packageName] of legacyGenerator.matchAll(
  /^const (\w+): &str = "(\.[\w.]+)";$/gmu,
)) {
  if (legacyGuardedPackages.includes(name)) guardedMessages.push(packageName);
}
// These privacy-sensitive fields must remain redacted even if an annotation is
// accidentally removed. Annotation-driven discovery alone cannot detect that
// regression.
const REQUIRED_REDACTED_FIELDS_BY_PROTO = new Map([
  ["identity/did/attestation/legacy/v1/core_attestation.proto", [
    "verification_method", "signature",
  ]],
  ["identity/credential/v1/subject_bundle.proto", ["salt", "value"]],
  ["identity/credential/legacy/v1/commitment_value.proto", ["v"]],
  ["identity/credential/legacy/v1/disclosure_item.proto", [
    "claim_path", "value", "salt", "merkle_path", "octets",
  ]],
  ["identity/presentation/policy/legacy/v1/disclosure_policy.proto", [
    "required_claims", "allowed_claimsets", "min_qeaa_profile", "claimsets",
    "claim_path", "operand", "value", "threshold", "range", "set", "octets",
    "min", "max", "values",
  ]],
]);

function walk(directory) {
  const paths = [];
  for (const entry of readdirSync(directory).sort()) {
    const path = join(directory, entry);
    if (statSync(path).isDirectory()) {
      paths.push(...walk(path));
    } else if (path.endsWith(".proto")) {
      paths.push(path);
    }
  }
  return paths;
}

function annotatedFields(source) {
  const fields = [];
  let message;
  for (const line of source.split(/\r?\n/u)) {
    const declaration = /^message ([A-Za-z][A-Za-z0-9_]*)\s*\{/u.exec(line);
    if (declaration !== null) {
      message = declaration[1];
    } else if (/^\s+message\s/u.test(line)) {
      throw new Error("nested messages require an explicit cleanup coverage mapping");
    }
    if (!line.includes("debug_redact = true")) {
      continue;
    }
    const match = /^\s*(?:optional\s+|repeated\s+)?(?:map<[^>]+>|[.A-Za-z0-9_]+)\s+([a-z][a-z0-9_]*)\s*=\s*[0-9]+\s*\[/u.exec(
      line,
    );
    if (match?.[1] === undefined || message === undefined) {
      throw new Error(`unable to parse debug_redact field: ${line.trim()}`);
    }
    fields.push({ field: match[1], message });
  }
  return fields;
}

let guardedFields = 0;

for (const protoPath of walk(protoRoot)) {
  const protoSource = readFileSync(protoPath, "utf8");
  const protoPackage = /^package ([\w.]+);/mu.exec(protoSource)?.[1];
  const fields = annotatedFields(protoSource);
  const relativeProto = relative(protoRoot, protoPath).replaceAll("\\", "/");
  for (const requiredField of REQUIRED_REDACTED_FIELDS_BY_PROTO.get(relativeProto) ?? []) {
    if (!fields.some(({ field }) => field === requiredField)) {
      throw new Error(`${relativeProto}:${requiredField} must retain debug_redact = true`);
    }
  }
  if (fields.length === 0) {
    continue;
  }
  const generatedFile = relativeProto.replaceAll("/", ".").replace(/\.proto$/u, "");
  // Key export has a private generated API and deliberately omits views.
  const privateKeyExport = relativeProto === "identity/keys/v1/export.proto";
  const generatedRoot = privateKeyExport
    ? "crates/keys/src/generated"
    : "crates/proto/src/generated/buffa";
  const generated = readFileSync(join(root, generatedRoot, `${generatedFile}.rs`), "utf8").replace(/\s+/gu, " ");
  const views = privateKeyExport
    ? ""
    : readFileSync(join(root, generatedRoot, `${generatedFile}.__view.rs`), "utf8").replace(/\s+/gu, " ");
  for (const { field, message } of fields) {
    const type = `.${protoPackage}.${message}`;
    if (!guardedMessages.some((prefix) => type === prefix || type.startsWith(`${prefix}.`))) {
      throw new Error(`${type}.${field} lacks a generated cleanup policy`);
    }
    if (
      !generated.includes(`impl ::buffa::sensitive::ZeroizeOnDrop for ${message} {`) ||
      !generated.includes(`impl ::core::ops::Drop for ${message} {`) ||
      (!privateKeyExport && !views.includes(`ZeroizeOnDrop for ${message}View<'a> {`))
    ) {
      throw new Error(`${relativeProto}:${message} lacks generated owned or view cleanup`);
    }
    guardedFields += 1;
  }
}

console.log(`generated cleanup covers all ${guardedFields} debug_redact protobuf fields`);
