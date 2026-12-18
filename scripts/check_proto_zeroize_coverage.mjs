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
// These public families contain identifying fields even when the imported
// descriptor does not annotate them. Inspect the primary generation request:
// a separate guarded mirror must not mask an unguarded public module.
const primaryGenerator = generator.split(/^  - local:/mu)[1] ?? "";
for (const family of [".identity.did.v1", ".identity.did.me.v1", ".meid.did.v1"]) {
  const primaryGuards = [...primaryGenerator.matchAll(/^\s*- zeroize_in=(\.[\w.]+)\s*$/gmu)]
    .map((match) => match[1]);
  if (!primaryGuards.includes(family)) {
    throw new Error(`${family} requires generated cleanup for its complete public graph`);
  }
}
const legacyGenerator = [
  "generate_legacy_projections.rs",
  "generate_legacy_mdoc.rs",
].map((path) => readFileSync(join(root, "crates/proto/tools", path), "utf8")).join("\n");
// Independent generated packages may use separate configuration calls. Check
// every call so shared guarded value graphs receive the same coverage audit.
const legacyGuardedPackages = [...legacyGenerator.matchAll(
  /\.zeroize_in\(&\[([\w,\s]+)\]\)/gu,
)].flatMap((match) => match[1].split(",").map((name) => name.trim()));
for (const [, name, packageName] of legacyGenerator.matchAll(
  /^const (\w+): &str = "(\.[\w.]+)";$/gmu,
)) {
  if (legacyGuardedPackages.includes(name)) guardedMessages.push(packageName);
}
// These privacy-sensitive fields must remain redacted even if an annotation is
// accidentally removed. Annotation-driven discovery alone cannot detect that
// regression.
const REQUIRED_REDACTED_FIELDS_BY_PROTO = new Map([
  ["identity/did/document/legacy/v1/document.proto", [
    "context", "id", "controller", "also_known_as", "prev", "nonce",
    "core_cbor", "current_core", "service_endpoint", "single", "multiple", "values",
  ]],
  ["identity/trust/jades/legacy/v1/header.proto", [
    "algorithm", "x5c", "x5t_s256", "x5t_o", "sig_x5ts", "issued_at",
    "signature_time", "value", "values",
  ]],
  ["identity/json/legacy/v1/value.proto", [
    "string_value", "array_value", "object_value", "values", "members", "name", "value",
  ]],
  ["identity/credential/legacy/v1/sd_jwt.proto", [
    "path", "encoded", "digest", "issuer_signed_jwt", "disclosures", "kb_jwt", "records",
    "salt_b64u", "key", "value", "sd_hash", "binding", "aud", "nonce",
  ]],
  ["identity/did/attestation/legacy/v1/core_attestation.proto", [
    "verification_method", "signature", "current_core", "created",
  ]],
  ["identity/credential/mdoc/legacy/v1/mdoc.proto", [
    "value", "values", "items", "entries", "random", "element_identifier",
    "element_value_cbor", "bstr", "received_cbor", "device_key_cose_key_cbor",
    "key_authorizations", "key_info_cbor", "name_spaces", "data_elements",
    "doc_type", "validity_info", "device_key_info", "value_digests", "status",
    "issuer_auth", "issuer_signed", "documents", "device_signed", "name_spaces_cbor",
    "device_auth", "validity", "namespace", "document", "mobile_security_object",
    "element_identifiers", "session_transcript_cbor", "device_name_spaces_cbor",
    "issuer_namespaces", "status_list", "identifier_list", "extensions", "name",
    "value_cbor", "uri", "certificate", "identifier",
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
  // Buf expands multiple field options across lines. Keep the declaration
  // attached to its redaction annotation without crossing a field boundary.
  const declarations = source.replace(/\[\s*\n([^;\[\]]*)\];/gu,
    (_, options) => "[" + options.replace(/\s+/gu, " ") + "];");
  for (const line of declarations.split(/\r?\n/u)) {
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
