// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { registrationInputs } from "../../registration-input.mjs";

function descriptors() {
  const scopes = ["RegistrationV15", "RegistrationV16", "RegistryKeys", "RegistryAnswers", "CertificateClaims"];
  return { file: [{
    name: "identity/eudi/registration/legacy/v1/registration_input.proto",
    package: "identity.eudi.registration.legacy.v1",
    messageType: scopes.map((scope) => ({
      name: scope + "Fixture",
      field: [{
        name: "registry_uri", jsonName: "registryURI", type: "TYPE_STRING",
        label: "LABEL_OPTIONAL", options: { debugRedact: true },
      }],
    })),
  }] };
}

test("registration projections use exact JSON names, reject unknown fields and wipe their owners", () => {
  const outputs = registrationInputs(descriptors());
  assert.equal(outputs.size, 5);
  for (const contents of outputs.values()) {
    assert.match(contents, /impl TryFrom<&crate::json::StrictValue> for Fixture/u);
    assert.match(contents, /serde\(rename = "registryURI"\)/u);
    assert.match(contents, /deny_unknown_fields/u);
    assert.match(contents, /ZeroizeOnDrop/u);
    assert.doesNotMatch(contents, /Option</u);
  }
});

test("projection generation rejects unsafe or incomplete input contracts", () => {
  for (const patch of [
    { options: {} }, { type: "TYPE_DOUBLE" }, { oneofIndex: 0 },
    { type: "TYPE_MESSAGE", typeName: ".foreign.Unknown" },
    { jsonName: 'alias", default' },
  ]) {
    const descriptor = descriptors();
    Object.assign(descriptor.file[0].messageType[0].field[0], patch);
    assert.throws(() => registrationInputs(descriptor), TypeError);
  }
  const incomplete = descriptors();
  incomplete.file[0].messageType.pop();
  assert.throws(() => registrationInputs(incomplete), TypeError);
});

test("lifecycle presence and service references use the generated registration types", () => {
  const descriptor = descriptors();
  const registration = descriptor.file[0].messageType.find((message) => message.name === "RegistrationV16Fixture");
  const prefix = ".identity.eudi.registration.legacy.v1.";
  registration.field.push({
    name: "status", jsonName: "status", type: "TYPE_ENUM", typeName: prefix + "ServiceRegistrationStatus",
    label: "LABEL_OPTIONAL", proto3Optional: true,
    options: { debugRedact: true, "[identity.json.legacy.v1.legacy_serde_skip_unset]": true },
  }, {
    name: "identifier", jsonName: "identifier", type: "TYPE_MESSAGE",
    typeName: prefix + "LegacyServiceReferenceIdentifier",
    label: "LABEL_OPTIONAL", options: { debugRedact: true },
  });
  const outputs = registrationInputs(descriptor);
  const raw = outputs.get("crates/eudi/rp-registration/src/model/generated/raw_v1_6_projection.rs");
  assert.match(raw, /impl crate::json::RegistrationProjection for Fixture/u);
  assert.match(raw, /crate::json::lifecycle\(value\.0\)/u);
  assert.match(raw, /WireRegistrationStatus::deserialize_legacy/u);
  assert.match(raw, /WireRegistrationStatus::serialize_legacy/u);
  assert.match(raw, /deserialize_with = "deserialize_present"/u);
  assert.match(raw, /legacy_registration::LegacyServiceReferenceIdentifier/u);
  assert.doesNotMatch(raw, /RawServiceReferenceIdentifier/u);
});

test("registration sections follow message ownership independently of declaration order", () => {
  const descriptor = descriptors();
  const messages = descriptor.file[0].messageType;
  const fixture = messages.find(({ name }) => name === "RegistrationV16Fixture");
  const base = "crates/eudi/rp-registration/src/model/generated/raw_v1_6";
  for (const name of ["RawLegalPerson", "RawServiceV16"]) {
    messages.push({ ...fixture, name: "RegistrationV16" + name });
  }
  for (const order of [messages, [...messages].reverse()]) {
    descriptor.file[0].messageType = order;
    const outputs = registrationInputs(descriptor);
    const parent = outputs.get(base + "_projection.rs");
    assert.match(parent, /impl crate::json::RegistrationProjection for Fixture/u);
    assert.doesNotMatch(parent, /struct Raw(?:LegalPerson|ServiceV1_6)/u);
    for (const [section, record] of [["parties", "RawLegalPerson"], ["services", "RawServiceV1_6"]]) {
      const part = outputs.get(base + "_" + section + "_projection.rs");
      assert.ok(parent.includes('include!("raw_v1_6_' + section + '_projection.rs");'));
      assert.ok(part.includes("struct " + record + " {"));
      assert.ok(part.includes("impl crate::json::RegistrationProjection for " + record));
      assert.match(part, /deny_unknown_fields/u);
    }
  }
});
