// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

// The descriptor may select native types and borrowing modes. It cannot
// supply Rust tokens, method bodies, attributes or output paths.
import { interfaceOwners } from "./native-owners.mjs";
const platforms = new Map([
  ["NATIVE_PLATFORM_HOST_CLOCK", 'not(all(target_arch = "wasm32", target_os = "unknown"))'],
  ["NATIVE_PLATFORM_NATIVE_OR_WASM", 'any(feature = "native", feature = "wasm")'],
  ["NATIVE_PLATFORM_DESKTOP_NATIVE", 'all(feature = "native", not(any(target_os = "android", target_os = "ios", target_os = "tvos", target_os = "watchos", target_os = "visionos")))'],
]);

function availability(record) {
  if (!record.platform) return [];
  const predicate = platforms.get(record.platform);
  requireValid(predicate);
  return ["#[cfg(" + predicate + ")]"];
}

const defaults = new Map([
  ["NATIVE_DEFAULT_DISABLED", "false"],
  ["NATIVE_DEFAULT_NO_DIGEST", "None"],
  ["NATIVE_DEFAULT_DID_UNSUPPORTED", "Err(DidApiError::ProviderCapabilityUnsupported)"],
  ["NATIVE_DEFAULT_ISSUANCE_UNSUPPORTED", "Err(CredentialIssueProviderError::CapabilityUnsupported)"],
  ["NATIVE_DEFAULT_REGISTRY_UNAVAILABLE", "Err(DidEbsiRegistryProviderError { reason: DidEbsiRegistryProviderErrorReason::Unavailable })"],
  ["NATIVE_DEFAULT_METADATA_UNSUPPORTED", "Err(OauthError::new(Reason::MetadataTransportPolicyUnsupported))"],
  ["NATIVE_DEFAULT_INVALID_ATTESTATION", "Err(OauthError::new(Reason::InvalidClientAttestation))"],
  ["NATIVE_DEFAULT_NO_FRESHNESS", "self.verify_status_list_credential(list_url, secured_credential).map(|list| (list, None))"],
]);

const option = "[identity.native.v1.native_module]";

function requireValid(condition) {
  if (!condition) throw new TypeError("Unsupported native interface");
}

function identifier(name) {
  requireValid(typeof name === "string" && /^[a-zA-Z][a-zA-Z_0-9]*$/u.test(name));
  return name;
}

function documentation(text) {
  requireValid(typeof text === "string" && text.trim().length > 0 && !/[\r\n]/u.test(text));
  return "/// " + text;
}

function unique(items) {
  const names = new Set(items.map((item) => identifier(item.name)));
  requireValid(names.size === items.length);
  return items;
}

function lifetime(value) {
  return "'" + (value === "_" ? "_" : identifier(value));
}

export function renderType(type, depth = 0) {
  requireValid(depth < 12 && type && (!type.mutable || type.borrowed || type.pointer) && (!type.borrowLifetime || type.borrowed));
  const parameters = (type.parameter ?? []).map((part) => renderType(part, depth + 1));
  let result;
  if (type.pointer && !type.name) {
    requireValid(!type.borrowed && parameters.length === 1 && type.parameter[0].pointer);
    return (type.mutable ? "*mut " : "*const ") + parameters[0];
  }
  if (type.lengthConstant) requireValid(type.slice && !type.length);
  if (type.slice || type.tuple) {
    requireValid(!type.name && !type.namespace && !type.lifetime && !(type.slice && type.tuple));
    if (type.slice) {
      requireValid(parameters.length === 1);
      if (type.length !== undefined) requireValid(Number.isSafeInteger(type.length) && type.length > 0 && type.length <= 65536);
      const count = type.lengthConstant ? identifier(type.lengthConstant) : type.length;
      result = "[" + parameters[0] + (count ? "; " + count : "") + "]";
    } else {
      requireValid(!type.length);
      result = "(" + parameters.join(", ") + (parameters.length === 1 ? "," : "") + ")";
    }
  } else {
    requireValid(!type.length);
    const components = [...(type.namespace ?? []), type.name].map(identifier);
    result = components.join("::");
    if (type.lifetime) parameters.unshift(lifetime(type.lifetime));
    if (type.item) {
      requireValid(["Iterator", "ExactSizeIterator", "IntoIterator"].includes(type.name));
      parameters.push("Item = " + renderType(type.item, depth + 1));
    }
    if (type.callback) {
      requireValid(!parameters.length && ["Fn", "FnOnce", "FnMut"].includes(type.name));
      const args = (type.callback.input ?? []).map((arg) => renderType(arg, depth + 1));
      const prefix = type.callback.lifetime ? "for<" + lifetime(type.callback.lifetime) + "> " : "";
      result = prefix + result + "(" + args.join(", ") + ")";
      if (type.callback.output) result += " -> " + renderType(type.callback.output, depth + 1);
    }
    if (parameters.length) result += "<" + parameters.join(", ") + ">";
  }
  if (type.dynamic || type.opaque) {
    requireValid(type.name && !(type.dynamic && type.opaque));
    result = (type.dynamic ? "dyn " : "impl ") + result;
  }
  if (type.outlives) result += " + " + lifetime(type.outlives);
  if (type.pointer) {
    requireValid(!type.borrowed && type.name);
    return (type.mutable ? "*mut " : "*const ") + result;
  }
  if (!type.borrowed) return result;
  const scope = type.borrowLifetime ? lifetime(type.borrowLifetime) + " " : "";
  return "&" + scope + (type.mutable ? "mut " : "") + result;
}

export function renderOperation(operation, provider = false, path = undefined) {
  const name = identifier(operation.name);
  const owner = operation.owner && identifier(operation.owner);
  const parameters = [];
  const args = [];
  if (operation.receiver) {
    requireValid(owner || provider);
    requireValid(!operation.mutableReceiver || operation.borrowReceiver);
    const scope = operation.receiverLifetime ? lifetime(operation.receiverLifetime) + " " : "";
    parameters.push(operation.borrowReceiver ? "&" + scope + (operation.mutableReceiver ? "mut " : "") + "self" : "self");
    args.push("self");
  }
  for (const arg of unique(operation.argument ?? [])) {
    requireValid(arg.name !== "self");
    if (arg.value) {
      requireValid(!arg.typeName && !arg.borrowed);
      const unused = provider && operation.fallback && operation.fallback !== "NATIVE_DEFAULT_NO_FRESHNESS";
      parameters.push((unused ? "_" : "") + arg.name + ": " + renderType(arg.value));
      args.push(arg.name);
      continue;
    }
    const type = arg.typeName === "bytes" ? "[u8]" : identifier(arg.typeName);
    requireValid(arg.borrowed || type !== "[u8]");
    parameters.push(arg.name + ": " + (arg.borrowed ? "&" : "") + type);
    args.push(arg.name);
  }
  let result = operation.output ? identifier(operation.output) : "()";
  if (operation.failure) result = "core::result::Result<" + result + ", " + identifier(operation.failure) + ">";
  if (operation.result) {
    requireValid(!operation.output && !operation.failure);
    result = renderType(operation.result);
  }
  const scopes = (operation.lifetime ?? []).map(lifetime);
  for (const constraint of operation.constraint ?? []) {
    const bounds = constraint.bound ? [renderType(constraint.bound)] : [];
    for (const additional of constraint.additionalBound ?? []) {
      const name = renderType(additional);
      requireValid(constraint.bound && !bounds.includes(name));
      bounds.push(name);
    }
    if (constraint.allowUnsized) bounds.push("?Sized");
    scopes.push(identifier(constraint.parameter) + (bounds.length ? ": " + bounds.join(" + ") : ""));
  }
  const generics = scopes.length ? "<" + scopes.join(", ") + ">" : "";
  const lines = availability(operation);
  if (operation.feature) {
    requireValid(/^[a-z][a-z0-9_-]*$/u.test(operation.feature));
    lines.push('#[cfg(feature = "' + operation.feature + '")]');
  }
  if (operation.ownerParameter) {
    requireValid(owner && !operation.ownerLifetime);
    const parameter = identifier(operation.ownerParameter);
    const declaration = operation.booleanParameter ? "const " + parameter + ": bool" :
      parameter + ": " + identifier(operation.ownerBound);
    lines.push("impl<" + declaration + "> " + owner + "<" + parameter + "> {");
  } else if (owner) {
    const scope = operation.ownerLifetime ? "<" + lifetime(operation.ownerLifetime) + ">" : "";
    lines.push("impl" + (operation.ownerLifetime === "_" ? "" : scope) + " " + (operation.crateOwner ? "crate::" : "") + owner + scope + " {");
  }
  for (const line of operation.documentation.split("\n")) {
    lines.push(line ? documentation(line) : "///");
  }
  if (operation.mustUse) lines.push("#[must_use]");
  if (operation.legacyFetch) lines.push('#[deprecated(since = "0.3.2", note = "implement fetch_metadata_response with transport evidence")]');
  if (operation.extendedArguments) {
    requireValid(parameters.length > 7);
    lines.push('#[expect(clippy::too_many_arguments, reason = "Preserve the published provider signature")]');
  }
  const signature = (provider ? "" : "pub ") + (operation.constant ? "const " : "") +
    "fn " + name + generics + "(" + parameters.join(", ") + ")" + (result === "()" ? "" : " -> " + result);
  if (operation.foreign) {
    // The C shim is compiled separately. Rust cannot diagnose a declaration
    // with mismatched argument order, pointer mutability or return width.
    requireValid(path === "trust/tsl-xmlsec-sys/src/bindings_foreign" &&
      !owner && !provider && !operation.fallback && !operation.constant &&
      signature === "pub fn meid_xmlsec_verify_tsl(xml: *const c_char, xml_len: usize, " +
        "trusted_roots_der: *const *const c_uchar, trusted_roots_der_lens: *const usize, " +
        "trusted_roots_count: usize, verification_time_unix: i64, allow_trusted_leaf: c_int, " +
        "signer_der: *mut c_uchar, signer_der_capacity: usize, signer_der_len: *mut usize) -> c_int");
    return ['#[allow(unsafe_code)]', 'extern "C" {', ...lines, signature + ";", "}"].join("\n");
  }
  if (provider) {
    requireValid(!owner && !operation.constant);
    const body = defaults.get(operation.fallback);
    requireValid(!operation.fallback || body);
    lines.push(signature + (body ? " { " + body + " }" : ";"));
  } else {
    requireValid(!operation.fallback);
    lines.push(signature + " {", (owner ? "Self::" : "") + name + "_impl(" + args.join(", ") + ")", "}");
  }
  if (owner) lines.push("}");
  return lines.join("\n");
}

export function renderFailure(failure) {
  requireValid(failure.variant?.length);
  const lines = [documentation(failure.documentation), "#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]",
    "#[non_exhaustive]", "pub enum " + identifier(failure.name) + " {"];
  for (const item of unique(failure.variant)) {
    lines.push(documentation(item.documentation));
    if (item.transparent) {
      requireValid(item.cause && !item.diagnostic);
      lines.push("#[error(transparent)]");
    } else {
      // Error text is static. Do not interpolate fields or runtime data.
      requireValid(typeof item.diagnostic === "string" && /^[A-Za-z0-9 .:_-]+$/u.test(item.diagnostic));
      lines.push('#[error("' + item.diagnostic + '")]');
    }
    const payload = item.cause ? "(" + (item.transparent ? "#[from] " : "") + identifier(item.cause) + ")" : "";
    lines.push(item.name + payload + ",");
  }
  return lines.concat("}").join("\n");
}

function renderEnum(descriptor) {
  requireValid(descriptor?.value?.length);
  const name = identifier(descriptor.name);
  const prefix = name.replace(/([a-z0-9])([A-Z])/gu, "$1_$2").toUpperCase() + "_";
  const lines = ["/// Native representation of the " + name + " contract.",
    "#[derive(Clone, Copy, Debug, Eq, PartialEq, Zeroize)]", "#[non_exhaustive]", "pub enum " + name + " {"];
  for (const item of unique(descriptor.value)) {
    requireValid(item.name.startsWith(prefix));
    const variant = item.name.slice(prefix.length).split("_").map((part) => part[0] + part.slice(1).toLowerCase()).join("");
    lines.push("/// Corresponds to `" + item.name + "`.", identifier(variant) + ",");
  }
  return lines.concat("}").join("\n");
}

const wirePackages = new Map([
  ["identity.did.document.legacy.v1", "legacy_did_document"],
  ["identity.eudi.registration.legacy.v1", "legacy_registration"],
]);

export function renderProjection(projection, messages) {
  const name = identifier(projection.name);
  const message = messages.get(projection.wireMessage);
  requireValid(message && projection.wireMessage.endsWith("." + message.name));
  const pkg = projection.wireMessage.slice(0, -message.name.length - 1);
  const module = wirePackages.get(pkg);
  requireValid(module && (!projection.decode || module === "legacy_did_document"));
  const wire = "reallyme_ssi_proto::generated::" + module + "::" + identifier(message.name);
  const lines = [
    "impl serde::Serialize for " + name + " {",
    "fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {",
    "serde::Serialize::serialize(&" + wire + "::from(self), serializer)",
    "}", "}",
  ];
  if (projection.decode) {
    lines.push("impl<'de> serde::Deserialize<'de> for " + name + " {",
      "fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {",
      "let wire = <" + wire + " as serde::Deserialize>::deserialize(deserializer)?;",
      "Ok(Self::from(&wire))", "}", "}");
  }
  return lines.join("\n");
}

export function renderJsonMember(binding, messages) {
  const source = messages.get(binding.sourceMessage);
  const field = source?.field.find((member) => member.number === binding.sourceTag);
  requireValid(field && field.jsonName && /^[A-Z][A-Z0-9_]*$/u.test(binding.name));
  return "const " + identifier(binding.name) + ": &str = " + literal(field.jsonName) + ";";
}

export function interfaceGroups(descriptors, messages, renderRecord) {
  const groups = new Map();
  const enums = new Map();
  for (const file of descriptors.file) {
    for (const entry of file.enumType ?? []) enums.set(file.package + "." + entry.name, entry);
  }
  for (const file of descriptors.file) {
    if (!file.options?.[option]) continue;
    const root = interfaceOwners.get(file.name);
    requireValid(root);
    for (const group of file.options[option]) {
      const path = [root, ...(group.namespace ?? []).map(identifier), identifier(group.name)].join("/");
      requireValid(!groups.has(path));
      const declarations = [];
      for (const projection of unique(group.projection ?? [])) declarations.push(renderProjection(projection, messages));
      for (const limit of unique(group.limit ?? [])) {
        requireValid(Number.isSafeInteger(limit.value) && limit.value > 0 && limit.value <= 0xffffffff);
        declarations.push(documentation(limit.documentation) + "\npub const " + limit.name +
          (limit.fixedWidth ? ": u32" : ": usize") + " = " + limit.value + ";");
        if (limit.name === "SHA256_DIGEST_LEN") {
          requireValid(limit.value === 32 && !limit.fixedWidth);
          declarations.push("/// SHA-256 digest bytes.\npub type Sha256Digest = [u8; SHA256_DIGEST_LEN];");
        }
      }
      for (const key of group.enumeration ?? []) declarations.push(renderEnum(enums.get(key)));
      for (const key of group.record ?? []) {
        const record = messages.get(key);
        requireValid(record && record.field.every((field) =>
          !["TYPE_STRING", "TYPE_BYTES"].includes(field.type) || field.options?.debugRedact));
        declarations.push(renderRecord(record.name, record));
      }
      for (const provider of unique(group.provider ?? [])) {
        const parents = (provider.parent ?? []).map((type) => renderType(type));
        const bounds = parents.length ? ": " + parents.join(" + ") : "";
        requireValid(provider.marker ? !provider.method : provider.method?.length);
        const methods = unique(provider.method ?? []).map((method) => renderOperation(method, true));
        declarations.push([...comments(provider.documentation), "pub trait " + provider.name + bounds + " {", ...methods, "}"].join("\n"));
      }
      if (group.algorithm) declarations.push(renderAlgorithms(group.algorithm));
      for (const member of unique(group.jsonMember ?? [])) declarations.push(renderJsonMember(member, messages));
      for (const accessor of group.accessor ?? []) {
        const source = messages.get(accessor.sourceMessage);
        const field = source?.field.find((member) => member.number === accessor.sourceTag);
        requireValid(field?.typeName === ".google.protobuf.Value" && field.options?.debugRedact);
        declarations.push("fn " + identifier(accessor.name) + "(value: &" + identifier(source.name) +
          ") -> Option<&" + identifier(accessor.target) + "> { value.r#" + identifier(field.name) + ".as_option() }");
      }
      for (const value of group.constant ?? []) declarations.push(renderConstant(value));
      for (const alias of group.alias ?? []) declarations.push(renderAlias(alias));
      for (const model of unique(group.model ?? [])) declarations.push(renderModel(model, messages));
      for (const failure of group.failure ?? []) declarations.push(renderFailure(failure));
      for (const operation of group.operation ?? []) declarations.push(renderOperation(operation, false, path));
      requireValid(declarations.length);
      groups.set(path, declarations);
    }
  }
  return groups;
}

const capabilities = new Set(["Sequence", "Clone", "Copy", "Debug", "Eq", "PartialEq", "Zeroize", "ZeroizeOnDrop",
  "Default", "Ord", "PartialOrd", "Hash", "Error", "thiserror::Error", "zeroize::Zeroize", "zeroize::ZeroizeOnDrop"]);
const visibility = new Map([
  ["NATIVE_VISIBILITY_PRIVATE", ""], ["NATIVE_VISIBILITY_PARENT", "pub(super) "],
  ["NATIVE_VISIBILITY_CRATE", "pub(crate) "], ["NATIVE_VISIBILITY_PUBLIC", "pub "],
]);

function comments(text) {
  if (!text) return [];
  return text.split("\n").map((line) => line ? documentation(line) : "///");
}

function diagnostic(record) {
  if (record.transparent) {
    requireValid(!record.diagnostic && record.member?.length === 1);
    return ["#[error(transparent)]"];
  }
  if (!record.diagnostic) return [];
  requireValid(!/[{}\x00-\x1f]/u.test(record.diagnostic));
  return ["#[error(" + JSON.stringify(record.diagnostic) + ")]"];
}

function members(record, source, variant) {
  const fields = record.member ?? [];
  if (source) requireValid(fields.length === source.field.length && new Set(fields.map((f) => f.sourceTag)).size === fields.length);
  if (!fields.length) return variant ? "" : ";";
  const named = Boolean(fields[0].name || fields[0].sourceTag);
  const values = fields.map((field) => {
    requireValid(visibility.has(field.visibility));
    const access = visibility.get(field.visibility);
    requireValid(!variant || !access);
    let name = field.name;
    if (source) {
      requireValid(!name && field.sourceTag);
      const original = source.field.find((f) => f.number === field.sourceTag);
      requireValid(original && original.label);
      const value = field.value.name === "Option" ? field.value.parameter?.[0] : field.value;
      requireValid(value);
      const octets = original.typeName === ".identity.credential.mdoc.legacy.v1.Octets";
      const bytes = (original.type === "TYPE_BYTES" || octets) && value.parameter?.[0]?.name === "u8";
      const sequence = value.name === "Vec" || (value.slice && !value.length && !value.lengthConstant);
      if (original.label === "LABEL_REPEATED") {
        requireValid(sequence || ["BTreeMap", "HashMap"].includes(value.name) ||
          (original.type === "TYPE_MESSAGE" && value.name?.endsWith("NameSpaces")));
      } else requireValid(!sequence || bytes);
      name = original.name;
    } else requireValid(!field.sourceTag);
    requireValid(Boolean(name) === named);
    const lines = comments(field.documentation);
    if (field.convert) lines.push("#[from]");
    if (field.skipWipe) lines.push("#[zeroize(skip)]");
    lines.push(access + (named ? identifier(name) + ": " : "") + renderType(field.value) + ",");
    return lines.join("\n");
  });
  if (named) return " {\n" + values.join("\n") + "\n}";
  return "(\n" + values.join("\n") + "\n)" + (variant ? "" : ";");
}

// Scalar and repeated fields must dispatch to the same protected owner.
// Legacy unit labels use enum framing only for the external profile. Their
// ProtoJSON representation remains a strict string in both cardinalities.
function scalarBindings(model) {
  const text = model.scalarPolicy === "NATIVE_SCALAR_POLICY_GUARDED_TEXT";
  const embedded = model.scalarPolicy === "NATIVE_SCALAR_POLICY_EMBEDDED_JSON";
  requireValid(text || embedded || model.scalarPolicy === "NATIVE_SCALAR_POLICY_GUARDED_BYTES");
  requireValid(!model.variant && !model.sourceMessage && !model.lifetime && !model.platform &&
    model.member?.length === 1 && model.member[0].visibility === "NATIVE_VISIBILITY_PRIVATE" &&
    !model.member[0].name);
  const owner = embedded ? "GuardedBytes" : text ? "SecretString" : "SecretBytes";
  requireValid(renderType(model.member[0].value) === owner);
  requireValid(text ? model.booleanParameter && model.parameter : !model.booleanParameter && !model.parameter);
  const param = text ? identifier(model.parameter) : "";
  const generic = text ? "<const " + param + ": bool>" : "";
  const target = identifier(model.name) + (text ? "<" + param + ">" : "");
  if (embedded) {
    // Validate a borrowed token before copying a wire payload. Reconstructing
    // a generic number here would change authenticated decimal spellings.
    return `impl ${target} {
        pub(crate) fn frame(input: &[u8]) -> Result<&serde_json::value::RawValue, buffa::DecodeError> {
            if input.len() > Self::MAX_BYTES {
                return Err(buffa::DecodeError::MessageTooLarge);
            }
            serde_json::from_slice(input).map_err(|_| buffa::DecodeError::Custom("invalid commitment value JSON"))
        }
    }
    impl buffa::ProtoBytes for ${target} {
        fn from_wire(payload: buffa::WirePayload<'_>) -> Result<Self, buffa::DecodeError> {
            Self::frame(payload.as_slice())?;
            ${owner}::from_wire(payload).map(Self)
        }
        fn decode_length_delimited(payload: &mut buffa::FieldPayload<impl buffa::bytes::Buf>) -> Result<Self, buffa::DecodeError> {
            if payload.remaining() > Self::MAX_BYTES {
                return Err(buffa::DecodeError::MessageTooLarge);
            }
            let value = ${owner}::decode_length_delimited(payload)?;
            Self::frame(value.as_slice())?;
            Ok(Self(value))
        }
    }`;
  }
  const scalar = "buffa::json_helpers::Proto" + (text ? "String" : "Bytes") + "Json";
  const borrowed = text ? "str" : "[u8]";
  const policy = `impl${generic} ${scalar} for ${target} {
    fn serialize_json<S: serde::Serializer>(value: &${borrowed}, encoder: S) -> Result<S::Ok, S::Error> {
        <${owner} as ${scalar}>::serialize_json(value, encoder)
    }
    fn deserialize_json<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        <${owner} as ${scalar}>::deserialize_json(decoder).map(Self)
    }
}
impl${generic} buffa::json_helpers::ProtoElemJson for ${target} {
    fn serialize_proto_json<S: serde::Serializer>(value: &Self, encoder: S) -> Result<S::Ok, S::Error> {
        <Self as ${scalar}>::serialize_json(value.as_ref(), encoder)
    }
    fn deserialize_proto_json<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        <Self as ${scalar}>::deserialize_json(decoder)
    }
}`;
  return policy;
}

export function renderModel(model, messages) {
  const access = visibility.get(model.visibility ?? "NATIVE_VISIBILITY_PUBLIC");
  requireValid(access !== undefined);
  const lines = [...availability(model), ...comments(model.documentation)];
  if (model.capability?.length) {
    requireValid(model.capability.every((item) => capabilities.has(item)));
    lines.push("#[derive(" + model.capability.join(", ") + ")]");
  }
  if (model.proofArbitrary) lines.push("#[cfg_attr(kani, derive(kani::Arbitrary))]");
  if (model.byteDiscriminant) lines.push("#[repr(u8)]");
  if (model.testClone) lines.push("#[cfg_attr(test, derive(Clone))]");
  if (model.nonExhaustive) lines.push("#[non_exhaustive]");
  if (model.mustUse) lines.push("#[must_use]");
  if (model.wipeOnDrop) lines.push("#[zeroize(drop)]");
  let name = identifier(model.name) + (model.lifetime ? "<" + lifetime(model.lifetime) + ">" : "");
  if (model.parameter) {
    requireValid(!model.lifetime);
    const param = identifier(model.parameter);
    name += "<" + (model.booleanParameter ? "const " + param + ": bool = false" : param) + ">";
  }
  if (model.variant?.length) {
    requireValid(!model.member && !model.sourceMessage && !model.diagnostic && !model.transparent);
    lines.push(access + "enum " + name + " {");
    for (const item of unique(model.variant)) {
      lines.push(...comments(item.documentation), ...diagnostic(item));
      if (item.isDefault) lines.push("#[default]");
      if (model.byteDiscriminant) {
        requireValid(!item.member && Number.isInteger(item.code) && item.code >= 0 && item.code <= 255);
        lines.push(item.name + " = " + item.code + ",");
      } else {
        requireValid(item.code === undefined);
        lines.push(item.name + members(item, undefined, true) + ",");
      }
    }
    lines.push("}");
  } else {
    const source = model.sourceMessage && messages.get(model.sourceMessage);
    requireValid(!model.sourceMessage || source);
    lines.push(...diagnostic(model), access + "struct " + name + members(model, source, false));
  }
  if (model.scalarPolicy !== undefined) lines.push(scalarBindings(model));
  return lines.join("\n");
}

function literal(text) {
  requireValid(typeof text === "string" && !/[\x00-\x1f]/u.test(text));
  return JSON.stringify(text);
}

export function renderConstant(record) {
  const lines = [...availability(record), ...comments(record.documentation)];
  const kind = ["integer", "text", "ascii", "reference", "labels"].filter((key) => Object.hasOwn(record, key));
  requireValid(kind.length === 1);
  let value;
  switch (kind[0]) {
    case "integer":
      requireValid(/^-?[0-9]+$/u.test(record.integer));
      value = BigInt(record.integer).toString();
      break;
    case "text": value = literal(record.text); break;
    case "ascii":
      requireValid(/^[ -~]+$/u.test(record.ascii));
      value = "b" + literal(record.ascii);
      break;
    case "reference": value = renderType(record.reference); break;
    case "labels":
      requireValid(record.labels.label?.length);
      value = "&[" + record.labels.label.map(literal).join(", ") + "]";
      break;
    default: throw new TypeError("Unsupported native constant");
  }
  if (record.addend) value += " + " + renderType(record.addend);
  if (record.increment) {
    requireValid(Number.isSafeInteger(record.increment) && record.increment > 0);
    value += " + " + record.increment;
  }
  lines.push("pub const " + identifier(record.name) + ": " + renderType(record.type) + " = " + value + ";");
  const body = lines.join("\n");
  return record.owner ? "impl " + identifier(record.owner) + " {\n" + body + "\n}" : body;
}

function renderAlias(alias) {
  const lines = comments(alias.documentation);
  if (alias.feature) {
    requireValid(/^[a-z][a-z0-9_-]*$/u.test(alias.feature));
    lines.push('#[cfg(feature = "' + alias.feature + '")]');
  }
  const type = renderType(alias.target);
  const access = visibility.get(alias.visibility ?? "NATIVE_VISIBILITY_PUBLIC");
  requireValid(access !== undefined);
  const name = identifier(alias.name);
  if (alias.reExport) {
    requireValid(!alias.parameter && /^[a-zA-Z0-9_:]+$/u.test(type));
    lines.push(access + "use " + type + " as " + name + ";");
  } else {
    const param = alias.parameter ? "<" + identifier(alias.parameter) + ">" :
      alias.lifetime ? "<" + lifetime(alias.lifetime) + ">" : "";
    lines.push(access + "type " + name + param + " = " + type + ";");
  }
  return lines.join("\n");
}

function renderAlgorithms(entries) {
  requireValid(entries.length && new Set(entries.map((item) => item.algorithm)).size === entries.length &&
    new Set(entries.map((item) => item.multicodec)).size === entries.length);
  const optional = (text) => text ? "Some(" + literal(text) + ")" : "None";
  const lines = ["/// Algorithms and their supported key representations.",
    "pub static ALGORITHM_REGISTRY: &[AlgorithmSpec] = &["];
  for (const item of entries) {
    requireValid(Number.isSafeInteger(item.publicKeyLength) && item.publicKeyLength > 0 &&
      (item.cose === undefined || Number.isSafeInteger(item.cose)));
    lines.push("AlgorithmSpec {", "alg: Algorithm::" + identifier(item.algorithm) + ",",
      "role: KeyRole::" + identifier(item.role) + ",", "public_key_len: " + item.publicKeyLength + ",",
      "multicodec_name: " + literal(item.multicodec) + ",", "jose_alg: " + optional(item.jose) + ",",
      "cose_alg: " + (item.cose === undefined ? "None" : "Some(" + item.cose + ")") + ",",
      "profile_type: " + optional(item.profile) + ",", "},");
  }
  return lines.concat("];").join("\n");
}
