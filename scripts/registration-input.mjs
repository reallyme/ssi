// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Signed ETSI inputs must distinguish a missing required member from a
// default-valued one. ProtoJSON's default elision and alternate field names
// would accept inputs that are invalid under the registration profiles.
import { spawnSync } from "node:child_process";

const schema = "identity/eudi/registration/legacy/v1/registration_input.proto";
const prefix = ".identity.eudi.registration.legacy.v1.";
const modules = new Map([
  ["RegistrationV15", "model/raw"],
  ["RegistrationV16", "model/raw_v1_6"],
  ["RegistryKeys", "registry/jose"],
  ["RegistryAnswers", "registry/payload"],
  ["CertificateClaims", "wrprc/parse"],
]);
const output = (path) => "crates/eudi/rp-registration/src/" + path.replace(/([^/]+)$/u, "generated/$1") + "_projection.rs";
const option = (member, name) => member.options?.["[identity.json.legacy.v1.legacy_serde_" + name + "]"] === true;
const rustName = (name) => name.replace(/V16$/u, "V1_6");

function requireSchema(condition) {
  if (!condition) throw new TypeError("Unsupported registration input descriptor");
}

function fieldType(field, scope, definitions, depth = 0) {
  requireSchema(depth <= 2 && field.options?.debugRedact);
  let type;
  switch (field.type) {
    case "TYPE_STRING":
      type = scope.startsWith("Registry") ? "String" : "GuardedJsonString";
      break;
    case "TYPE_BOOL": type = "bool"; break;
    case "TYPE_INT64": type = "i64"; break;
    case "TYPE_UINT64": type = "u64"; break;
    case "TYPE_ENUM":
      requireSchema(field.typeName === prefix + "ServiceRegistrationStatus");
      type = "RegistrationStatusField";
      break;
    case "TYPE_MESSAGE": {
      const message = definitions.get(field.typeName);
      if (field.typeName === ".identity.json.legacy.v1.LegacyJsonValue") type = "StrictValue";
      else if (field.typeName === ".identity.json.legacy.v1.LegacyJsonObject") type = "BTreeMap<GuardedJsonString, StrictValue>";
      else if (field.typeName === prefix + "LegacyServiceReferenceIdentifier") type = "reallyme_ssi_proto::generated::legacy_registration::LegacyServiceReferenceIdentifier";
      else if (message && option(message, "transparent")) {
        requireSchema(message.field.length === 1 && message.field[0].label === "LABEL_REPEATED");
        type = fieldType(message.field[0], scope, definitions, depth + 1);
      } else {
        requireSchema(message);
        type = rustName(message.name);
      }
      break;
    }
    default: requireSchema(false);
  }
  if (field.label === "LABEL_REPEATED") return "Vec<" + type + ">";
  requireSchema(field.label === "LABEL_OPTIONAL" && (field.oneofIndex === undefined || field.proto3Optional));
  return field.proto3Optional ? "Option<" + type + ">" : type;
}

function render(scope, message, definitions) {
  const name = rustName(message.name);
  const derives = ["serde::Deserialize"];
  const serializable = scope === "RegistrationV16" || ["RawWrprcCredential", "RawWrprcClaim", "RawIntermediary"].includes(name);
  if (serializable) derives.push("serde::Serialize");
  // Single-record envelopes transfer the payload to validation with
  // mem::take so the envelope can still wipe itself on every error path.
  if (["RawWalletRelyingParty", "RawWalletRelyingPartyV1_6", "RawSupervisoryAuthority"].includes(name)) derives.push("Default");
  // Map owners explicitly wipe their keys and values in their Drop impls.
  if (!["RawCredential", "RawCredentialV1_6", "RawClaimV1_6", "RawWrprcCredential"].includes(name)) {
    derives.push("Zeroize", "ZeroizeOnDrop");
  }
  const visibility = name.startsWith("RawWalletRelyingParty") ? "pub(crate) " :
    ["RawLocalizedText", "RawPolicy", "RawCredential", "JwksDocument", "ProtectedHeader"].includes(name) ? "pub(super) " : "";
  const lines = ["#[derive(" + derives.join(", ") + ")]", "#[serde(deny_unknown_fields)]", visibility + "struct " + name + " {"];
  for (const field of message.field) {
    requireSchema(/^[A-Za-z][A-Za-z0-9_]*$/u.test(field.jsonName));
    const attrs = [];
    if (field.jsonName !== field.name) attrs.push('rename = "' + field.jsonName + '"');
    if (option(field, "skip_empty") || option(field, "skip_false") || (serializable && field.proto3Optional)) attrs.push("default");
    if (option(field, "skip_unset")) attrs.push('deserialize_with = "deserialize_present"');
    if (serializable && field.proto3Optional) attrs.push('skip_serializing_if = "Option::is_none"');
    if (attrs.length) lines.push("    #[serde(" + attrs.join(", ") + ")]");
    const exported = name === "RawPolicy" || name === "JwksDocument" || (name === "ProtectedHeader" && field.name === "typ");
    lines.push("    " + (exported ? "pub(super) " : "") + field.name + ": " + fieldType(field, scope, definitions) + ",");
  }
  lines.push("}", "");
  // Decode only descriptor-owned records. The borrowed graph already passed
  // duplicate, nesting and size checks and must not be serialized again.
  lines.push(`impl TryFrom<&crate::json::StrictValue> for ${name} {
      type Error = crate::RegistrationError;
      fn try_from(value: &crate::json::StrictValue) -> Result<Self, Self::Error> {
          <Self as serde::Deserialize>::deserialize(value)
              .map_err(|_| crate::RegistrationError::from_reason(crate::RegistrationErrorReason::InvalidField))
      }
  }`);
  if (serializable) {
    // Project exact descriptor names and presence into the bounded protobuf
    // graph. Never serialize an unchecked record to manufacture a JSON tree.
    lines.push("impl crate::json::RegistrationProjection for " + name + " {",
      "fn project(&self) -> Result<crate::json::StrictValue, crate::RegistrationError> {",
      "let mut record = crate::json::record(" + message.field.length + ")?;");
    for (const field of message.field) {
      if (field.proto3Optional) lines.push("if let Some(value) = &self." + field.name + " {");
      const member = field.proto3Optional ? "value" : "&self." + field.name;
      const projected = field.typeName === prefix + "ServiceRegistrationStatus" ?
        "crate::json::lifecycle(" + member + ".0)?" : "crate::json::RegistrationProjection::project(" + member + ")?";
      lines.push("crate::json::append(&mut record, " + JSON.stringify(field.jsonName) + ", " + projected + ");");
      if (field.proto3Optional) lines.push("}");
    }
    lines.push("Ok(crate::json::complete(record))", "}", "}");
  }
  return lines.join("\n") + "\n";
}

// Explicit null must fail on optional fields marked skip_unset. Serde's
// ordinary Option decoder collapses null and a missing field into None.
function fieldAdapters(messages) {
  const fields = messages.flatMap((message) => message.field ?? []);
  let source = "";
  if (fields.some((field) => option(field, "skip_unset"))) {
    source += `fn deserialize_present<'de, D: serde::Deserializer<'de>, T: serde::Deserialize<'de>>(decoder: D) -> Result<Option<T>, D::Error> {
        T::deserialize(decoder).map(Some)
    }

`;
  }
  if (fields.some((field) => field.typeName === prefix + "ServiceRegistrationStatus")) {
    source += `use reallyme_ssi_proto::generated::legacy_registration::ServiceRegistrationStatus as WireRegistrationStatus;

    #[derive(serde::Deserialize, serde::Serialize, Zeroize, ZeroizeOnDrop)]
    #[serde(transparent)]
    struct RegistrationStatusField(
        #[serde(deserialize_with = "WireRegistrationStatus::deserialize_legacy", serialize_with = "WireRegistrationStatus::serialize_legacy")]
        WireRegistrationStatus,
    );

`;
  }
  return source;
}

export function registrationInputs(descriptors) {
  const file = descriptors.file.find((entry) => entry.name === schema);
  requireSchema(file && "." + file.package + "." === prefix);
  const definitions = new Map();
  const sources = new Map();
  const groups = new Map();
  for (const message of file.messageType) {
    const scope = [...modules.keys()].find((name) => message.name.startsWith(name));
    requireSchema(scope || option(message, "transparent"));
    const local = { ...message, name: message.name.slice(scope?.length ?? 0) };
    definitions.set(prefix + message.name, local);
    if (!scope) continue;
    if (!groups.has(scope)) groups.set(scope, []);
    groups.get(scope).push(local);
  }
  for (const [scope, path] of modules) {
    const messages = groups.get(scope);
    requireSchema(messages?.length);
    const header = "// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved\n//\n// SPDX-License-Identifier: MIT OR Apache-2.0\n\n// Generated by protoc-gen-ssi. DO NOT EDIT.\n// source: " + schema + "\n\n";
    // Keep shared field adapters in the parent scope. Emit whole records,
    // including their projections, so descriptor order cannot split an impl.
    const sections = new Map([["", []]]);
    for (const message of messages) {
      if (option(message, "transparent")) continue;
      const section = scope === "RegistrationV16" ? registrationSection(message.name) : "";
      if (!sections.has(section)) sections.set(section, []);
      sections.get(section).push(render(scope, message, definitions));
    }
    const includes = [];
    for (const [section, records] of sections) {
      if (!section) continue;
      const fileName = output(path + "_" + section);
      includes.push('include!("' + fileName.split("/").at(-1) + '");');
      sources.set(fileName, formatProjection(header + records.join("\n")));
    }
    const body = [fieldAdapters(messages), ...includes, ...sections.get("")].join("\n");
    sources.set(output(path), formatProjection(header + body));
  }
  return sources;
}

function registrationSection(name) {
  switch (name) {
    case "RawWalletRelyingPartyV16":
    case "RawServiceV16":
      return "services";
    case "RawLegalPerson":
    case "RawNaturalPerson":
    case "RawLaw":
    case "RawSupervisoryAuthority":
      return "parties";
    default:
      return "";
  }
}

function formatProjection(source) {
  const formatted = spawnSync("rustfmt", ["--edition", "2021", "--emit", "stdout"], {
    input: source, encoding: "utf8", timeout: 15000,
  });
  requireSchema(formatted.status === 0 && formatted.stdout.length);
  return formatted.stdout;
}
