// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

// Native APIs preserve borrowed secrets, validated transport handles and
// mandatory values. Message membership, names and presence come from Buf.
import { interfaceGroups } from "./native-interface.mjs";
import { resultGroups } from "./native-results.mjs";
import { spawnSync } from "node:child_process";

const destinations = {
  "credential/src/commands/section_01": "CredentialValidateRequest CredentialCheckStatusRequest CredentialVerificationContext CredentialValidationPolicy",
  "credential/vc/api/src/model": "IssueCredentialRequest CustomProfile",
  "delivery/siop/core/src/model": "SiopAuthenticationRequest SiopAuthenticationResponse",
  "did/core/api/src/commands/section_01": "DidCreateRequest DidValidationRequest DidUpdateRequest DidDeactivateRequest DidRotateSelectedKeysRequest DidReplaceCompromisedKeysRequest",
  "did/core/api/src/commands/section_02": "DidRotateRelationshipKeysDocumentRequest DidRotateAllDocumentKeysRequest DidSetKeyRelationshipsDocumentRequest DidDesignateMessagingPreKeysRequest DidRotateMessagingPreKeysRequest",
  "did/core/api/src/dereference": "DidDereferenceRequest",
  "did/core/api/src/resolve/section_01": "DidResolveRequest DidResolutionTrustedHead DidResolutionFreshness",
  "did/core/engine/src/validate/domain_response": "DomainResponse",
  "did/methods/ebsi/src/registry": "DidEbsiRegistryWriteRequest DidEbsiRegistryWriteResponse",
  "did/methods/ebsi/src/resolution": "DidEbsiResolveRequest",
  "did/methods/web/src/provider": "DidWebPublicationRequest",
  "did/methods/web/src/resolution": "DidWebHttpRequest DidWebHttpResponse",
  "eudi/etsi-eaa-conformance/src/portrait": "PortraitDisclosureRequest",
  "eudi/rp-registration/src/model/authorize_request": "CredentialRequest",
  "oauth/src/attestation_client_auth": "AttestationPopRequest",
  "oauth/src/dpop": "DpopProofRequest",
  "oauth/src/metadata_transport": "MetadataFetchRequest MetadataFetchResponse MetadataConnectionEvidence",
  "oauth/src/par": "ParRequest ParResponse",
  "presentation/api/src/commands/section_01": "PresentationRequestCreateRequest PresentationVerificationContext PresentationExpected PresentationDisclosureFact PresentationVerificationFacts PresentationStatusFact PresentationQeaaFact",
  "presentation/api/src/commands/section_02": "PresentationPresentRequest PresentationVerifyRequest",
  "presentation/core/src/binding": "PresentationBinding",
  "revocation/src/ocsp/receipt": "ParsedOcspResponse",
};

const projection = {
  ParRequest: "identity.oauth.legacy.v1.LegacyParRequest",
  ParResponse: "identity.oauth.legacy.v1.LegacyParResponse",
  AttestationPopRequest: "identity.oauth.legacy.v1.LegacyAttestationPopClaims",
  DomainResponse: "identity.did.v1.DomainResponse",
};
const traits = {
  QeaaMetadataPolicy: "Clone, Copy, Debug, Eq, PartialEq",
  ...Object.fromEntries(["QeaaCompliance", "QtspInfo", "QeaaPolicies", "IssuerCredential",
    "KeyManagement", "IdentityProofing", "AuditInfo", "RevocationPolicy", "StandardsVersions",
    "VerificationResolvers", "VerificationProvenance"].map((name) => [name, "Eq, PartialEq, Zeroize, ZeroizeOnDrop"])),
  CredentialVerificationContext: "Default, Eq, PartialEq",
  CredentialValidationPolicy: "Clone, Copy, Debug, Eq, PartialEq",
  SiopAuthenticationRequest: "PartialEq, Eq, Zeroize, ZeroizeOnDrop",
  SiopAuthenticationResponse: "PartialEq, Eq, Zeroize, ZeroizeOnDrop",
  DidCreateRequest: "Debug, Clone, PartialEq, Eq",
  DidValidationRequest: "Debug, Clone",
  DidDereferenceRequest: "Debug, Clone, PartialEq, Eq",
  DidResolveRequest: "Clone, PartialEq, Eq",
  DidResolutionTrustedHead: "Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop",
  DidResolutionFreshness: "Debug, Clone, Copy, PartialEq, Eq",
  DomainResponse: "Clone, Default",
  CredentialRequest: "Zeroize, ZeroizeOnDrop",
  AttestationPopRequest: "PartialEq, Eq",
  DpopProofRequest: "PartialEq",
  ParRequest: "PartialEq, Eq",
  ParResponse: "PartialEq, Eq",
  PresentationRequestCreateRequest: "Eq, PartialEq",
  PresentationVerificationContext: "Clone, Copy, Debug, Eq, PartialEq",
  PresentationExpected: "Default, Eq, PartialEq",
  PresentationDisclosureFact: "Eq, PartialEq",
  PresentationVerificationFacts: "Eq, PartialEq",
  PresentationStatusFact: "Clone, Copy, Debug, Eq, PartialEq",
  PresentationQeaaFact: "Eq, PartialEq",
  PresentationPresentRequest: "PartialEq",
  PresentationVerifyRequest: "PartialEq",
  PresentationBinding: "Clone, PartialEq, Eq",
  ParsedOcspResponse: "ZeroizeOnDrop",
};
const borrowed = new Set(["DidWebPublicationRequest", "DidWebHttpRequest", "DidEbsiRegistryWriteRequest", "PortraitDisclosureRequest"]);
const internal = new Set(["MetadataFetchRequest", "MetadataFetchResponse", "MetadataConnectionEvidence", "CredentialRequest", "PortraitDisclosureRequest"]);
const scalar = { TYPE_STRING: "String", TYPE_UINT32: "u32", TYPE_UINT64: "u64", TYPE_BOOL: "bool", TYPE_INT64: "i64", TYPE_BYTES: "Vec<u8>" };
const mapped = {
  Strings: "Vec<String>", Services: "Vec<Service>", DomainVerifications: "Vec<DomainVerification>",
  DidDocument: "DIDDocument", Duration: "Duration", LegacyClaimPath: "ClaimPath",
  LegacyVpPolicy: "VpPolicy", LegacyPredicateOperand: "reallyme_disclosure_policy::PredicateOperand",
  LegacyJsonObject: "BTreeMap<String, LegacyJsonValue>", LegacyJsonValue: "LegacyJsonValue",
  LegacyPkceChallenge: "Option<PkceChallenge>", LegacyAdditionalAuthorizationParameters: "AdditionalAuthorizationParameters",
  LegacyAttestationClientAuthentication: "Option<AttestationClientAuthentication>",
};
function check(valid) {
  if (!valid) throw new TypeError("Unsupported native API descriptor");
}

function nativeType(owner, field) {
  const name = field.name;
  const reference = field.type === "TYPE_MESSAGE" || field.type === "TYPE_ENUM";
  check(reference === (field.typeName !== undefined));
  if (reference) check(/^([.][A-Za-z_][A-Za-z_0-9]*)+$/u.test(field.typeName));
  const ref = field.typeName?.split(".").at(-1);
  const repeated = field.label === "LABEL_REPEATED";
  check(repeated || (field.label === "LABEL_OPTIONAL" && (field.oneofIndex === undefined || field.proto3Optional)));
  let type = ref ? mapped[ref] ?? ref : scalar[field.type];
  check(type && /^[a-z][a-z_0-9]*$/u.test(name));
  if (["IssuerCredential.cert_fingerprint_sha256", "IdentityProofing.evidence_hash", "AuditInfo.audit_report_hash"].includes(owner + "." + name)) {
    check(type === "Vec<u8>" && !repeated && !field.proto3Optional);
    return "Sha256Digest";
  }
  if (owner === "DomainResponse") {
    check(repeated && ["DnsTxtEntry", "WellknownEntry"].includes(ref));
    return ref === "DnsTxtEntry" ? "HashMap<String, Vec<String>>" : "HashMap<String, String>";
  }
  if (borrowed.has(owner) && type === "String") type = "&'a str";
  if (ref === "DidDocument" && owner === "DidEbsiRegistryWriteRequest") type = "&'a DidEbsiDocument";
  if (ref === "DidDocument" && owner === "DidWebPublicationRequest") type = "&'a DidWebDocument";
  if (owner === "CredentialRequest" && type === "String") type = "BoundedText";
  if (owner === "DidWebHttpRequest" && name === "url") type = "&'a Url";
  if (owner.startsWith("Metadata") && type === "String" && owner === "MetadataFetchRequest") type = "Zeroizing<String>";
  if (name === "port" || name === "peer_port") type = owner.startsWith("Metadata") ? "NonZeroU16" : "u16";
  if (name === "status" && type === "u32") type = "u16";
  if (name === "max_response_bytes") type = "usize";
  if (name === "approved_addresses" || name === "peer_address") type = "IpAddr";
  if (type === "Vec<u8>" && (owner.startsWith("Presentation") || name === "certificate_sha256")) type = "[u8; 32]";
  if (repeated) return owner === "DidWebHttpRequest" ? "&'a [" + type + "]" : "Vec<" + type + ">";
  return field.proto3Optional ? "Option<" + type + ">" : type;
}

function docs(comment) {
  return comment?.trimEnd().split("\n").map((line) => "///" + line.trimEnd()) ?? [];
}

export function renderNativeRecord(name, descriptor) {
  check(descriptor?.field?.length);
  check(/^[A-Z][A-Za-z0-9]*$/u.test(name));
  check(new Set(descriptor.field.map((field) => field.name)).size === descriptor.field.length);
  const lines = docs(descriptor.comment);
  if (traits[name]) lines.push("#[derive(" + traits[name] + ")]");
  const pub = internal.has(name) ? "" : name === "ParsedOcspResponse" ? "pub(super) " : "pub ";
  lines.push("pub struct " + name + (borrowed.has(name) ? "<'a>" : "") + " {");
  for (const field of descriptor.field) {
    const member = name === "AttestationPopRequest" && field.name === "aud" ? "audience" : field.name;
    lines.push(...docs(field.comment));
    if (!field.comment) lines.push("/// Schema field `" + field.name + "`.");
    if (name === "ParsedOcspResponse" && member === "status") lines.push("#[zeroize(skip)]");
    lines.push(pub + member + ": " + nativeType(name, field) + ",");
  }
  lines.push("}");
  return lines.join("\n");
}

export function nativeViews(descriptors) {
  const messages = new Map();
  for (const file of descriptors.file) {
    const comments = new Map((file.sourceCodeInfo?.location ?? []).map((loc) => [loc.path?.join("."), loc.leadingComments]));
    for (const [i, descriptor] of (file.messageType ?? []).entries()) {
      const path = "4." + i;
      const field = (descriptor.field ?? []).map((f, j) => ({ ...f, comment: comments.get(path + ".2." + j) }));
      const qualified = file.package + "." + descriptor.name;
      check(!messages.has(qualified));
      if (file.package === "identity.native.v1") {
        // Redaction must survive any future use in generated wire bindings.
        check(field.every((f) => f.options?.debugRedact === true));
      }
      messages.set(qualified, { ...descriptor, field, comment: comments.get(path) });
    }
  }
  const projected = resultGroups(messages, docs);
  for (const [path, group] of Object.entries(destinations)) {
    const bodies = group.split(" ").map((name) => renderNativeRecord(name, messages.get(projection[name] ?? "identity.native.v1." + name)));
    projected.set(path, bodies);
  }
  for (const [path, bodies] of interfaceGroups(descriptors, messages, renderNativeRecord)) {
    check(!projected.has(path));
    projected.set(path, bodies);
  }
  const sources = new Map();
  for (const [path, bodies] of projected) {
    const input = "// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved\n// SPDX-License-Identifier: MIT OR Apache-2.0\n\n// Generated by protoc-gen-ssi from protobuf descriptors. DO NOT EDIT.\n\n" + bodies.join("\n\n") + "\n";
    sources.set("crates/" + path.replace(/([^/]+)$/u, "generated/$1") + "_api.rs", input);
  }
  // Format bounded batches to amortize process startup. Refuse ambiguous
  // splits so a comment can never redirect declarations to another module.
  const files = new Map();
  const entries = [...sources];
  const boundary = "// SSI native projection boundary";
  const batchSize = 12;
  for (let start = 0; start < entries.length; start += batchSize) {
    const batch = entries.slice(start, start + batchSize);
    check(batch.every(([, source]) => !source.includes(boundary)));
    const input = batch.map(([, source]) => source).join("\n" + boundary + "\n");
    const result = spawnSync("rustfmt", ["--edition", "2021", "--emit", "stdout"], {
      input, encoding: "utf8", timeout: 30000, maxBuffer: 8 * 1024 * 1024,
    });
    check(result.status === 0 && result.stdout.length);
    const outputs = result.stdout.split("\n" + boundary + "\n");
    check(outputs.length === batch.length);
    batch.forEach(([path], index) => files.set(path, outputs[index].trim() + "\n"));
  }
  return files;
}
