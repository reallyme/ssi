// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited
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
