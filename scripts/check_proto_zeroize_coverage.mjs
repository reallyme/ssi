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
const guardedMessages = new Set(
  [...generator.matchAll(/^\s*- zeroize_in=(\.[\w.]+)\s*$/gmu)]
    .map((match) => match[1]),
);
const COVERAGE_SOURCE_BY_PROTO = new Map([
  ["identity/audit/v1/audit.proto", ["crates/proto/src/zeroize_credential.rs"]],
  ["identity/credential/v1/credential.proto", ["crates/proto/src/zeroize_credential.rs"]],
  ["identity/credential/v1/subject_bundle.proto", ["crates/proto/src/zeroize_credential.rs"]],
  ["identity/eudi/v1/catalogue.proto", ["crates/proto/src/zeroize_eudi_pid.rs"]],
  ["identity/eudi/v1/pid.proto", ["crates/proto/src/zeroize_eudi_pid.rs"]],
  [
    "identity/presentation/v1/presentation.proto",
    ["crates/proto-codec/src/presentation/own_presentation_proto.rs"],
  ],
  ["identity/status/v1/status_list.proto", ["crates/proto/src/zeroize_status.rs"]],
]);

// These privacy-sensitive fields must remain redacted even if an annotation is
// accidentally removed. Annotation-driven discovery alone cannot detect that
// regression.
const REQUIRED_REDACTED_FIELDS_BY_PROTO = new Map([
  ["identity/credential/v1/subject_bundle.proto", ["salt", "value"]],
]);

const ONEOF_VARIANT_FIELDS = new Set([
  "cryptographic_key",
  "claims_based",
  "cose_key",
  "certificate_sha256",
  "common_root",
  "did",
  "did_verification_method",
  "jwk_json",
  "federation_entity_id",
  "hardware_attestation",
  "issuer_and_serial",
  "key_attestation",
  "mdoc",
  "mdoc_jpeg",
  "multikey",
  "opaque_identifier",
  "public_key",
  "persona",
  "prepared",
  "range",
  "raw",
  "revealed_value",
  "request_bound_proof_package",
  "sd_jwt",
  "sd_jwt_jpeg_data_url",
  "sd_jwt_vc",
  "set",
  "subject_public_key_info_der",
  "threshold",
  "uri",
  "validated_certificate_der",
  "x509_certificate_der",
  "x509_chain",
  "x509_subject",
  "zk",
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

function pascalCase(field) {
  return field
    .split("_")
    .map((part) => `${part.slice(0, 1).toUpperCase()}${part.slice(1)}`)
    .join("");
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

function fieldHasCleanup(field, cleanupSource) {
  const fieldAccess = new RegExp(`\\.${field}(?![A-Za-z0-9_])`, "u");
  if (fieldAccess.test(cleanupSource)) {
    return true;
  }
  return (
    ONEOF_VARIANT_FIELDS.has(field) &&
    cleanupSource.includes(`::${pascalCase(field)}`)
  );
}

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
  const cleanupPaths = COVERAGE_SOURCE_BY_PROTO.get(relativeProto);
  if (cleanupPaths === undefined) {
    throw new Error(`${relativeProto} has redacted fields but no cleanup owner`);
  }
  const cleanupSource = cleanupPaths
    .map((path) => readFileSync(join(root, path), "utf8"))
    .join("\n");
  const generatedFile = relativeProto.replaceAll("/", ".").replace(/\.proto$/u, "");
  const generated = readFileSync(
    join(root, "crates/proto/src/generated/buffa", `${generatedFile}.rs`),
    "utf8",
  );
  const views = readFileSync(
    join(root, "crates/proto/src/generated/buffa", `${generatedFile}.__view.rs`),
    "utf8",
  );
  for (const { field, message } of fields) {
    if (guardedMessages.has(`.${protoPackage}.${message}`)) {
      if (
        !generated.includes(`impl ::buffa::sensitive::ZeroizeOnDrop for ${message} {`) ||
        !views.includes(`ZeroizeOnDrop for ${message}View<'a> {`)
      ) {
        throw new Error(`${relativeProto}:${message} lacks generated owned or view cleanup`);
      }
      continue;
    }
    if (!fieldHasCleanup(field, cleanupSource)) {
      throw new Error(`${relativeProto}:${field} has no structural cleanup coverage`);
    }
  }
}

console.log("every debug_redact protobuf field has a registered cleanup owner");
