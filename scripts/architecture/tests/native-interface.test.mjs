// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { interfaceGroups, renderFailure, renderJsonMember, renderModel, renderOperation, renderProjection, renderType } from "../../native-interface.mjs";

const decode = {
  name: "decode", documentation: "Decode a bounded record.",
  argument: [{ name: "bytes", typeName: "bytes", borrowed: true }],
  output: "Record", failure: "RecordError",
};

test("generated operations retain borrowed inputs and typed failures", () => {
  const body = renderOperation(decode);
  assert.match(body, /pub fn decode\(bytes: &\[u8\]\) -> core::result::Result<Record, RecordError>/u);
  assert.match(body, /decode_impl\(bytes\)/u);
  assert.match(renderOperation({ name: "rank", documentation: "Order.", receiver: true,
    constant: true, owner: "Level", output: "u8" }), /pub const fn rank\(self\) -> u8/u);
});

test("ambiguous arguments, unsupported receivers and source injection fail closed", () => {
  for (const change of [{ argument: [...decode.argument, ...decode.argument] }, { receiver: true },
    { output: "Record {}" }, { argument: [{ name: "b", typeName: "bytes" }] },
    { documentation: "Invalid.\rpub fn injected() {}" }, { name: "../decode" }]) {
    assert.throws(() => renderOperation({ ...decode, ...change }), TypeError);
  }
});

test("generated error text cannot interpolate fields or contain executable tokens", () => {
  const failure = { name: "RecordError", documentation: "Record errors." };
  const item = { name: "Rejected", documentation: "Rejected.", cause: "Field" };
  const render = (diagnostic) => renderFailure({ ...failure, variant: [{ ...item, diagnostic }] });
  assert.match(render("invalid field"), /Rejected\(Field\)/u);
  for (const diagnostic of ["field {0}", "{}", 'bad")]\npub fn injected()', ""]) {
    assert.throws(() => render(diagnostic), TypeError);
  }
});

test("native records require a compiled descriptor and redacted sensitive fields", () => {
  const file = { name: "identity/native/v1/audit.proto", options: {
    "[identity.native.v1.native_module]": [{ name: "model", record: ["test.Record"] }],
  } };
  const records = new Map();
  const render = () => interfaceGroups({ file: [file] }, records, (name) => name);
  assert.throws(render, TypeError);
  const field = { type: "TYPE_STRING" };
  records.set("test.Record", { name: "Record", field: [field] });
  assert.throws(render, TypeError);
  field.options = { debugRedact: true };
  assert.deepEqual(render().get("audit/src/model"), ["Record"]);
  file.name = "unknown.proto";
  assert.throws(render, TypeError);
});

test("every documentation line remains a comment", () => {
  assert.match(renderOperation({ ...decode, documentation: "Record.\npub fn injected()" }),
    /^\/\/\/ pub fn injected\(\)$/mu);
});

test("nested type constructors preserve ownership and reject ambiguous or excessive nesting", () => {
  const digest = { borrowed: true, borrowLifetime: "a", slice: true, length: 32, parameter: [{ name: "u8" }] };
  assert.equal(renderType({ name: "Option", parameter: [digest] }), "Option<&'a [u8; 32]>");
  for (const invalid of [{ ...digest, name: "Record" }, { ...digest, length: -1 },
    { ...digest, length: 2 ** 32 }, { name: "Record", mutable: true }, { name: "T>", borrowed: true }]) {
    assert.throws(() => renderType(invalid), TypeError);
  }
  const nested = { name: "Option" };
  nested.parameter = [nested];
  assert.throws(() => renderType(nested), TypeError);
});

test("foreign declarations require the shim owner and its exact C ABI", () => {
  const foreign = { ...decode, foreign: true, name: "meid_xmlsec_verify_tsl" };
  assert.throws(() => renderOperation(foreign), TypeError);
  assert.throws(() => renderOperation(foreign, false, "trust/tsl-xmlsec-sys/src/bindings_foreign"), TypeError);
  assert.throws(() => renderOperation(foreign, true), TypeError);
});

test("provider fallbacks must be defined by the schema and cannot supply code", () => {
  const available = { name: "enabled", documentation: "Check capability.", output: "bool",
    fallback: "NATIVE_DEFAULT_DISABLED", receiver: true, borrowReceiver: true };
  assert.match(renderOperation(available, true), /fn enabled\(&self\) -> bool \{ false \}/u);
  assert.throws(() => renderOperation({ ...available, fallback: "true" }, true), TypeError);
  assert.throws(() => renderOperation(available), TypeError);
});

function renderGroup(group) {
  const file = { name: "identity/native/v1/audit.proto", options: {
    "[identity.native.v1.native_module]": [{ name: "internal", ...group }],
  } };
  return interfaceGroups({ file: [file] }, new Map(), () => assert.fail()).get("audit/src/internal");
}

test("internal projections preserve the visibility of each type and field", () => {
  const model = { name: "Secret", visibility: "NATIVE_VISIBILITY_PARENT",
    capability: ["Zeroize", "ZeroizeOnDrop"], member: [
      { name: "value", value: { name: "String" }, visibility: "NATIVE_VISIBILITY_PRIVATE" },
    ] };
  const render = (change) => renderGroup({ model: [{ ...model, ...change }] });
  const [body] = render({});
  assert.match(body, /pub\(super\) struct Secret/u);
  assert.match(body, /\nvalue: String,/u);
  assert.match(body, /derive\(Zeroize, ZeroizeOnDrop\)/u);
  assert.throws(() => render({ visibility: "NATIVE_VISIBILITY_UNSPECIFIED" }), TypeError);
  assert.throws(() => render({ capability: ["Unreviewed"] }), TypeError);
  assert.throws(() => render({ sourceMessage: "missing.Record" }), TypeError);
  assert.throws(() => renderGroup({ namespace: [".."], model: [model] }), TypeError);
});

test("algorithm registrations reject duplicate identities, codecs and invalid sizes", () => {
  const key = { algorithm: "Ed25519", role: "Signing", multicodec: "ed25519-pub", publicKeyLength: 32 };
  const [body] = renderGroup({ algorithm: [key] });
  assert.match(body, /Algorithm::Ed25519/u);
  assert.match(body, /public_key_len: 32/u);
  for (const algorithm of [[key, { ...key, algorithm: "Other" }],
    [key, { ...key, multicodec: "other" }], [{ ...key, publicKeyLength: 0 }], [{ ...key, cose: 1.5 }]]) {
    assert.throws(() => renderGroup({ algorithm }), TypeError);
  }
});

test("wire projections require owned descriptors and preserve registration validation", () => {
  const did = "identity.did.document.legacy.v1.LegacyController";
  const registration = "identity.eudi.registration.legacy.v1.LegacyCredentialRequest";
  const foreign = "untrusted.legacy.v1.LegacyController";
  const descriptors = new Map([did, registration, foreign].map((key) => [key, { name: key.split(".").at(-1) }]));
  const bind = (wireMessage, decode) => renderProjection({ name: "Record", wireMessage, decode }, descriptors);
  assert.match(bind(did, true), /legacy_did_document::LegacyController as serde::Deserialize/u);
  assert.match(bind(registration, false), /legacy_registration::LegacyCredentialRequest::from/u);
  assert.doesNotMatch(bind(registration, false), /Deserialize/u);
  assert.throws(() => bind(registration, true), TypeError);
  assert.throws(() => bind(foreign, false), TypeError);
  assert.throws(() => bind(did + "Missing", false), TypeError);
});

test("JSON member names follow descriptor tags and reject missing fields", () => {
  const messages = new Map([["wire.Value", { field: [{ number: 7, name: "value", jsonName: "payload" }] }]]);
  const field = { sourceMessage: "wire.Value", sourceTag: 7, name: "MEMBER" };
  assert.equal(renderJsonMember(field, messages), 'const MEMBER: &str = "payload";');
  assert.throws(() => renderJsonMember({ ...field, sourceTag: 8 }, messages), TypeError);
  assert.throws(() => renderJsonMember({ ...field, sourceMessage: "missing" }, messages), TypeError);
});

test("protected scalar policy requires the matching private owner and cardinality adapters", () => {
  const bytes = {
    name: "Fixture", documentation: "Guarded bytes.",
    scalarPolicy: "NATIVE_SCALAR_POLICY_GUARDED_BYTES",
    member: [{ visibility: "NATIVE_VISIBILITY_PRIVATE", value: { name: "SecretBytes" } }],
  };
  const source = renderModel(bytes, new Map());
  assert.match(source, /ProtoBytesJson for Fixture/u);
  assert.match(source, /ProtoElemJson for Fixture/u);
  const embedded = { ...bytes, scalarPolicy: "NATIVE_SCALAR_POLICY_EMBEDDED_JSON",
    member: [{ visibility: "NATIVE_VISIBILITY_PRIVATE", value: { name: "GuardedBytes" } }] };
  const frame = renderModel(embedded, new Map());
  assert.match(frame, /impl buffa::ProtoBytes for Fixture/u);
  assert.match(frame, /payload.remaining\(\) > Self::MAX_BYTES/u);
  assert.throws(() => renderModel({ ...embedded, member: bytes.member }, new Map()), TypeError);
  const text = { ...bytes, scalarPolicy: "NATIVE_SCALAR_POLICY_GUARDED_TEXT",
    parameter: "LABEL", booleanParameter: true,
    member: [{ visibility: "NATIVE_VISIBILITY_PRIVATE", value: { name: "SecretString" } }] };
  assert.match(renderModel(text, new Map()), /ProtoStringJson for Fixture<LABEL>/u);
  for (const patch of [{ member: bytes.member }, { booleanParameter: false },
    { scalarPolicy: "NATIVE_SCALAR_POLICY_UNSPECIFIED" }, { variant: [{ name: "Invalid" }] }]) {
    assert.throws(() => renderModel({ ...text, ...patch }, new Map()), TypeError);
  }
});
