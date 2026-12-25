#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { checkArchitecture } from "./architecture/check.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const failures = [];

function absolute(path) {
  return resolve(root, path);
}

function read(path) {
  return readFileSync(absolute(path), "utf8");
}

function requirePath(path) {
  if (!existsSync(absolute(path))) {
    failures.push(`${path}: required proto-first path is missing`);
  }
}

function rejectPath(path) {
  if (existsSync(absolute(path))) {
    failures.push(`${path}: forbidden legacy or misplaced path exists`);
  }
}

function requireText(path, needle) {
  if (!read(path).includes(needle)) {
    failures.push(`${path}: missing ${JSON.stringify(needle)}`);
  }
}

function requireTextBelow(directory, needle) {
  const sourceFiles = filesBelow(directory, (path) => path.endsWith(".rs"));
  if (!sourceFiles.some((path) => read(path).includes(needle))) {
    failures.push(`${directory}: missing ${JSON.stringify(needle)}`);
  }
}

function rejectText(path, needle) {
  if (read(path).includes(needle)) {
    failures.push(`${path}: contains forbidden ${JSON.stringify(needle)}`);
  }
}

function rejectPattern(path, pattern, description) {
  if (pattern.test(read(path))) {
    failures.push(`${path}: contains forbidden ${description}`);
  }
}

function requireMaximumLines(path, maximum) {
  const lineCount = read(path).split("\n").length;
  if (lineCount > maximum) {
    failures.push(`${path}: source has ${lineCount} lines; maximum is ${maximum}`);
  }
}

function filesBelow(directory, predicate) {
  const result = [];
  const visit = (relative) => {
    for (const entry of readdirSync(absolute(relative))) {
      const path = `${relative}/${entry}`;
      const metadata = statSync(absolute(path));
      if (metadata.isDirectory()) {
        visit(path);
      } else if (predicate(path)) {
        result.push(path);
      }
    }
  };
  visit(directory);
  return result;
}

const forbiddenCompatibilityCrates = [
  "crates/proto-audit",
  "crates/proto-common",
  "crates/proto-credential",
  "crates/proto-did",
  "crates/proto-identity-core",
  "crates/proto-presentation",
  "crates/proto-status",
  "crates/proto-trust",
];

requirePath("crates/ssi/Cargo.toml");
requirePath("crates/proto-codec/Cargo.toml");
requirePath("docs/ARCHITECTURE.md");
requireText("crates/ssi/Cargo.toml", 'name = "reallyme-ssi"');
requireText("crates/proto-codec/Cargo.toml", 'name = "reallyme-ssi-proto-codec"');
requireText("docs/ARCHITECTURE.md", "proto_layout: canonical");
requirePath("crates/proto/Cargo.toml");
rejectPath("crates/identity-core");
rejectPath("crates/vp");
rejectPath("crates/proto/identity-codec");
rejectPath("crates/did/core/proto");
rejectPath("crates/presentation/proto");

// Package and field coverage come from compiled descriptors, including every
// nested message and every generated package owned by this repository.
checkArchitecture(root, "proto");
requirePath("crates/proto/src/generated.rs");
requirePath("crates/proto/src/generated/guarded_common/reallyme.identity.common.v1.mod.rs");
requireText("crates/proto/src/generated/guarded_common/reallyme.identity.common.v1.errors.rs",
  "impl ::buffa::sensitive::ZeroizeOnDrop for IdentityStackError {}");
rejectText("crates/proto/src/generated/guarded_common/reallyme.identity.common.v1.errors.rs",
  "__buffa_unknown_fields");

requirePath("crates/proto/src/generated/guarded_eudi/identity.eudi.v1.mod.rs");
requireText("crates/proto/src/generated/guarded_eudi/identity.eudi.v1.catalogue.rs",
  "impl ::buffa::sensitive::ZeroizeOnDrop for EudiCatalogueValidation {}");
rejectText("crates/proto/src/generated/guarded_eudi/identity.eudi.v1.catalogue.rs", "__buffa_unknown_fields");
requireText("crates/proto/src/generated/guarded_eudi/identity.eudi.v1.pid.rs",
  "impl ::buffa::sensitive::ZeroizeOnDrop for EudiPidValidation {}");
rejectText("crates/proto/src/generated/guarded_eudi/identity.eudi.v1.pid.rs", "__buffa_unknown_fields");
requireText("crates/proto/src/generated/guarded_eudi/identity.eudi.v1.requirements.rs",
  "impl ::buffa::sensitive::ZeroizeOnDrop for EudiRequirementControl {}");
requireText("crates/proto/src/generated/guarded_eudi/identity.eudi.v1.requirements.rs",
  "impl ::buffa::sensitive::ZeroizeOnDrop for EudiRequirementReference {}");
requireText("crates/proto/src/generated/guarded_eudi/identity.eudi.v1.requirements.rs",
  "impl ::buffa::sensitive::ZeroizeOnDrop for EudiRequirementRegistrySummary {}");
rejectText("crates/proto/src/generated/guarded_eudi/identity.eudi.v1.requirements.rs", "__buffa_unknown_fields");

requirePath("crates/proto/src/generated/guarded_did/meid.did.v1.mod.rs");
requireText("buf.gen.yaml", "zeroize_in=.meid.did.v1");
requireText("buf.gen.yaml", "borrowed_views_only_in=.meid.did.v1");
requireText(
  "crates/proto/src/generated/guarded_did/meid.did.v1.did.rs",
  "impl ::buffa::sensitive::ZeroizeOnDrop for DIDDocument {}",
);
rejectText(
  "crates/proto/src/generated/guarded_did/meid.did.v1.did.rs",
  "__buffa_unknown_fields",
);
requirePath("crates/keys/src/generated/identity.keys.v1.export.rs");
rejectText("crates/proto/src/generated/buffa/mod.rs", "mod keys");
rejectPattern("crates/keys/src/lib.rs", /pub(?:\([^)]*\))?\s+mod generated/u, "public key export bindings");
for (const cratePath of forbiddenCompatibilityCrates) {
  rejectPath(cratePath);
}

rejectPath("crates/proto/proto/reallyme/identity/v1");
rejectPath("crates/proto-codec/src/operation");
rejectPath("crates/dispatch");
rejectPath("crates/provider");
rejectPath("protos");
rejectPath("proto");
rejectPath("crates/proto-codec/vectors");
rejectPath("crates/proto/src/generated/connect");
rejectPath("packages/swift");
rejectPath("packages/kotlin");
rejectPath("packages/wasm");
rejectPath("bindings");
rejectPath("gen");
rejectPath("examples");

for (const proto of filesBelow(
  "crates/proto",
  (path) => path.includes("/proto/") && path.endsWith(".proto"),
)) {
  rejectPattern(proto, /^\s*(service|rpc)\s/m, "service declaration");
}

// The canonical generated directory owns the public SSI protobuf packages.
// Key export bindings are private to the keys crate. Crypto is referenced
// through the package published by its owning repository.
for (const manifest of [
  "Cargo.toml",
  "crates/proto/Cargo.toml",
  "crates/proto-codec/Cargo.toml",
]) {
  rejectText(manifest, "connectrpc");
}

requireText("buf.gen.yaml", "clean: true");
requireText("buf.gen.yaml", "strategy: all");
requireText("buf.gen.yaml", "views=true");
requireText("buf.gen.yaml", "json=true");
requireText(
  "crates/claims/src/commitment/encode_claim_value.rs",
  "LegacyCommitmentValue::default()",
);
rejectText("crates/claims/src/commitment/section_04.rs", "write_canonical_claim_value");
requireText(
  "crates/presentation/sd-jwt/src/disclosure.rs",
  "impl TryFrom<&LegacyDisclosureItem> for DisclosureItem",
);
requireText(
  "crates/presentation/sd-jwt/src/disclosure.rs",
  "impl From<&DisclosureItem> for LegacyDisclosureItem",
);
rejectPattern(
  "crates/presentation/sd-jwt/src/disclosure.rs",
  /\b(?:serde|serde_json|Serialize|Deserialize)\b/,
  "disclosure JSON must use the generated record",
);
for (const [path, projection] of [
  ["crates/envelopes/sd_jwt/src/holder_binding.rs", "SdJwtKeyBindingClaims"],
  ["crates/credential/vc/ietf-sd-jwt/src/rfc9901/section_01.rs", "SdJwtKeyBindingClaims"],
  ["crates/credential/vc/ietf-sd-jwt/src/rfc9901/section_04.rs", "SdJwtArrayDigest"],
  ["crates/credential/vc/ietf-sd-jwt/src/project_claims.rs", "SdJwtConfirmation"],
  ["crates/delivery/web/core/src/google_wallet/signer.rs", "GoogleWalletSaveClaims"],
  ["crates/delivery/web/core/src/google_wallet/model_json.rs", "LegacyGoogleWalletObject"],
  ["crates/delivery/siop/core/src/model_json.rs", "LegacySiopIdTokenClaims"],
  ["crates/status/src/token_status_list/model_json.rs", "LegacyTokenStatusListClaims"],
  ["crates/oauth/src/authorization_json.rs", "LegacyParRequest"],
  ["crates/oauth/src/metadata_json.rs", "LegacyAuthorizationServerMetadata"],
  ["crates/oauth/src/dpop_json.rs", "LegacyDpopHeader"],
  ["crates/trust/jades/src/header.rs", "LegacyJadesProtectedHeader"],
  ["crates/eudi/rp-registration/src/wrprc/proof/jades_profile.rs", "LegacyTypedCertificateHeader"],
  ["crates/credential/vc/ietf-sd-jwt/src/rfc9901_json.rs", "LegacySdJwtArtifact"],
  ["crates/credential/vc/ietf-sd-jwt/src/payload_json.rs", "LegacySdJwtDisclosure"],
  ["crates/oauth/src/bind_attested_client_key.rs", "LegacyClientAttestationBindingClaims"],
  ["crates/oauth/src/attestation_client_auth/validate.rs", "LegacyClientAttestationHeader"],
  ["crates/delivery/siop/verifier/src/verifier.rs", "LegacySiopProtectedHeader"],
  ["crates/delivery/web/validator/src/validator.rs", "LegacyDeliveryProtectedHeader"],
  ["crates/oauth/src/attestation_client_auth.rs", "LegacyAttestationProfileClaims"],
  ["crates/status/src/token_status_list/verify_jwt.rs", "TokenStatusX5cProtectedHeader"],
  ["crates/delivery/siop/verifier/src/subject_binding.rs", "reallyme_jose::jwk::thumbprint_sha256"],
  ["crates/oauth/src/dpop.rs", "reallyme_jose::jwk::thumbprint_sha256(&members)"],
  ["crates/oauth/src/dpop.rs", "reallyme_jose::jwk::JwkThumbprintMembers"],
  ["crates/oauth/src/dpop.rs", "jwk: &LegacyJsonValue"],
]) {
  requireText(path, projection);
  rejectPattern(path, /\bjson!\s*\(/u, "hand-built JSON object");
}
rejectPattern("crates/oauth/src/dpop.rs", /\b(?:thumbprint_sha256_from_json|serde_json|to_json_value)\b/u, "untyped JWK projection");
requireText(
  "crates/delivery/contact/core/src/cbor/projection.rs",
  'include!("contact_projection.rs")',
);
rejectText("crates/delivery/contact/core/src/cbor/projection.rs", "contact_projection! {");
rejectText("crates/eudi/rp-registration/src/wrprc/parse.rs", "struct SemanticClaims");
requireText(
  "crates/eudi/rp-registration/src/wrprc/parse.rs",
  "LegacyWrprcSemanticClaims::default()",
);
requireText(
  "crates/eudi/rp-registration/src/wrprc/binding_json.rs",
  "LegacyRegistrationBinding::default()",
);
requireText("crates/profiles/src/profile.rs", "impl TryFrom<&LegacyInteroperabilityProfile> for Profile");
requireText("crates/profiles/src/profile.rs", "impl From<Profile> for LegacyInteroperabilityProfile");
requireText("crates/profiles/tests/profile_json_tests.rs", "serde_json::from_str::<LegacyInteroperabilityProfile>");
rejectPattern(
  "crates/profiles/src/profile.rs",
  /\b(?:serde|serde_json|Serialize|Deserialize)\b/,
  "profile JSON must use the generated interoperability profile record",
);
requireText(
  "crates/did/core/engine/src/projection_binding.rs",
  "LegacyDidProjectionBinding::default()",
);
requireText("crates/proto/Cargo.toml", '"/proto/**/*.proto"');
requireText("crates/proto/Cargo.toml", '"/tests/**/*"');
rejectText("crates/proto/Cargo.toml", "reallyme-ssi-proto-codec");
rejectText("crates/proto/Cargo.toml", "reallyme-identity-dispatch");
requireText("crates/proto-codec/Cargo.toml", "reallyme-ssi-proto =");
requireMaximumLines("crates/proto-codec/src/lib.rs", 100);
for (const path of [
  ...filesBelow("crates/proto-codec/src", (candidate) => candidate.endsWith(".rs")),
]) {
  requireMaximumLines(path, 500);
}
rejectPattern(
  "crates/proto-codec/src/lib.rs",
  /^\s*(pub\s+)?(async\s+)?fn\s/m,
  "function implementation in thin crate root",
);
requireText("scripts/check-protos-fresh.sh", "git -C");
requireText("docs/ARCHITECTURE.md", "reallyme/identity");
requireText(
  "crates/ssi/tests/facade_surface_tests.rs",
  "generated::proto::reallyme::identity::common::v1::IdentityStackError",
);
requireText(
  "crates/ssi/tests/facade_surface_tests.rs",
  "generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason",
);
rejectText(
  "crates/ssi/tests/facade_surface_tests.rs",
  "generated::proto::reallyme_identity_core",
);

// Shared contracts must remain schema-owned, including compatibility projections.
const schemaRoot = "crates/proto/proto";
const disclosureOwners = filesBelow(schemaRoot, (path) => path.endsWith(".proto"))
  .filter((path) => /enum\s+DisclosureMode\s*\{/u.test(read(path)));
if (disclosureOwners.length !== 1 || disclosureOwners[0] !== `${schemaRoot}/identity/credential/v1/claims.proto`) {
  failures.push("DisclosureMode must have exactly one schema definition in credential/v1/claims.proto");
}
// Descriptor checks above bind legacy string fields to their schema enums and
// original wire identities. Requiring enum-typed replacement fields here would
// contradict that compatibility contract.
requireText(`${schemaRoot}/identity/audit/v1/provenance.proto`, "message VerificationProvenance");
for (const path of ["crates/claims/src/model.rs", "crates/presentation/core/src/model.rs"]) {
  rejectPattern(path, /enum\s+DisclosureMode\b/u, "hand-written disclosure contract");
}
rejectPattern("crates/trust/api/src/dto.rs", /(?:struct|enum)\s+(?:Trust\w+|Certificate\w+|AuthorizationPurpose|X509\w+)/u, "copied trust receipt contract");
requireText("crates/trust/api/src/dto.rs", "pub use reallyme_trust::dto::{");
rejectPattern("crates/did/core/engine/src/validate/diagnostic.rs", /enum\s+DidValidation(?:Code|Location)\b/u, "hand-written diagnostic value set");
rejectPattern("crates/revocation/src/model.rs", /enum\s+(?:SoftFailMode|RevocationSource)\b/u, "hand-written revocation value set");


if (failures.length > 0) {
  for (const failure of failures) {
    console.error(`proto-first boundary check failed: ${failure}`);
  }
  process.exit(1);
}

if (!process.exitCode) console.log("proto-first boundary checks passed");
