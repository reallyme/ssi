// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { descriptorIndex, fieldFingerprint, protoFindings } from "../proto.mjs";

const DOMAIN = "[identity.json.legacy.v1.legacy_enum_domain]";
const LABEL = "[identity.json.legacy.v1.legacy_json_name]";
function fixture() {
  return { file: [{ name: "example/v1/value.proto", package: "example.v1", messageType: [{ name: "Envelope", field: [{ name: "kind", number: 1, type: "TYPE_STRING", label: "LABEL_OPTIONAL", jsonName: "kind", options: { [DOMAIN]: "example.v1.Kind" } }] }], enumType: [{ name: "Kind", value: [{ name: "KIND_UNSPECIFIED", number: 0 }, { name: "KIND_ACTIVE", number: 1, options: { [LABEL]: "active" } }] }] }] };
}
function findings(descriptors, mutate) {
  const index = descriptorIndex(descriptors, ["example/v1/value.proto"]);
  const field = index.fields.get("example.v1.Envelope.kind");
  const policy = { strings: [{ field: "example.v1.Envelope.kind", fingerprint: fieldFingerprint(field), semantics: "closed", rationale: "Preserve the original scalar wire representation." }], enums: [], uniqueEnums: [] };
  mutate?.(index, policy);
  return protoFindings(index, ["crates/proto/src/generated/buffa/example.v1.mod.rs"], policy);
}
test("a schema-bound scalar vocabulary preserves its original protobuf wire identity", () => {
  assert.deepEqual(findings(fixture()), []);
});
test("an adjacent enum without a field binding cannot satisfy a closed value contract", () => {
  const value = fixture();
  delete value.file[0].messageType[0].field[0].options[DOMAIN];
  assert.ok(findings(value).some((entry) => entry.rule === "string-value-contract"));
});
test("unknown domains, duplicate labels and missing nonzero labels fail closed", () => {
  for (const mutate of [
    (value) => { value.file[0].messageType[0].field[0].options[DOMAIN] = "example.v1.Unknown"; },
    (value) => { value.file[0].enumType[0].value.push({ name: "KIND_OTHER", number: 2, options: { [LABEL]: "active" } }); },
    (value) => { delete value.file[0].enumType[0].value[1].options[LABEL]; },
  ]) {
    const value = fixture(); mutate(value);
    assert.ok(findings(value).some((entry) => entry.rule === "string-value-contract"));
  }
});
test("changing a declared label invalidates the reviewed field fingerprint", () => {
  const first = descriptorIndex(fixture(), ["example/v1/value.proto"]);
  const changed = fixture(); changed.file[0].enumType[0].value[1].options[LABEL] = "changed";
  const second = descriptorIndex(changed, ["example/v1/value.proto"]);
  assert.notEqual(fieldFingerprint(first.fields.get("example.v1.Envelope.kind")), fieldFingerprint(second.fields.get("example.v1.Envelope.kind")));
});

test("Serde string projections require unique ordinals and explicit list bounds", () => {
  const value = fixture();
  const field = value.file[0].messageType[0].field[0];
  field.options["[identity.json.legacy.v1.legacy_serde_enum]"] = true;
  assert.ok(findings(value).some((entry) => entry.rule === "string-value-contract"));
  value.file[0].enumType[0].value[1].options["[identity.json.legacy.v1.legacy_serde_index]"] = 0;
  assert.deepEqual(findings(value), []);
  field.label = "LABEL_REPEATED";
  for (const budget of [undefined, 0, 1025]) {
    field.options["[identity.json.legacy.v1.legacy_serde_max_entries]"] = budget;
    assert.ok(findings(value).some((entry) => entry.rule === "string-value-contract"));
  }
  field.options["[identity.json.legacy.v1.legacy_serde_max_entries]"] = 64;
  assert.deepEqual(findings(value), []);
});

test("legacy algorithm labels require one known canonical cryptographic identity", () => {
  const value = fixture();
  value.file[0].messageType.push({ name: "CryptoAlgorithmIdentifier", field: [
    { name: "signature", number: 1, type: "TYPE_ENUM", typeName: ".example.v1.SignatureAlgorithm", label: "LABEL_OPTIONAL" },
  ] });
  value.file[0].enumType.push({ name: "SignatureAlgorithm", value: [
    { name: "SIGNATURE_ALGORITHM_UNSPECIFIED", number: 0 }, { name: "SIGNATURE_ALGORITHM_EXAMPLE", number: 1 },
  ] });
  const binding = (index, policy) => policy.enums.push({
    field: "example.v1.Envelope.kind", enum: "example.v1.Kind", legacy: true,
    canonicalAlgorithm: "example.v1.CryptoAlgorithmIdentifier",
  });
  for (const identity of [undefined, {}, { signature: "SIGNATURE_ALGORITHM_UNSPECIFIED" }, { signature: "UNKNOWN" }]) {
    value.file[0].enumType[0].value[1].options["[identity.json.legacy.v1.legacy_crypto_algorithm]"] = identity;
    assert.ok(findings(value, binding).some((entry) => entry.rule === "enum-value-contract"));
  }
  value.file[0].enumType[0].value[1].options["[identity.json.legacy.v1.legacy_crypto_algorithm]"] = { signature: "SIGNATURE_ALGORITHM_EXAMPLE" };
  assert.deepEqual(findings(value, binding), []);
});
