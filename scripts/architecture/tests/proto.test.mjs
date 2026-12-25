// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { descriptorIndex, fieldFingerprint, protoFindings } from "../proto.mjs";
import { applyRecords } from "../records.mjs";
import { providerPolicyFindings } from "../check.mjs";

const scalar = { name: "value", number: 1, label: "LABEL_OPTIONAL", type: "TYPE_STRING", jsonName: "value" };
function fixture(extraFiles = []) {
  const file = { name: "identity/example/v1/example.proto", package: "identity.example.v1", messageType: [{ name: "Model", field: [scalar] }], enumType: [{ name: "Mode", value: [{ name: "MODE_UNSPECIFIED", number: 0 }] }] };
  const files = [file, ...extraFiles];
  return {
    index: descriptorIndex({ file: files }, files.map((entry) => entry.name)),
    files: files.map((entry) => `crates/proto/src/generated/buffa/${entry.package}.mod.rs`),
    policy: { strings: [{ field: "identity.example.v1.Model.value", fingerprint: fieldFingerprint(scalar), semantics: "text", rationale: "Arbitrary bounded caller text." }], enums: [], uniqueEnums: ["Mode"] },
  };
}
const check = ({ index, files, policy }) => protoFindings(index, files, policy);

test("SDK ownership agrees with tracked policy and optional local instructions", () => {
  const policy = "Platform provider selection belongs in the downstream\nSwift and Kotlin SDK packages.";
  const qualified = "Provider selection belongs in `example/sdk/packages/swift` and `example/sdk/packages/kotlin`.";
  assert.deepEqual(providerPolicyFindings(policy, undefined), []);
  assert.deepEqual(providerPolicyFindings(policy, policy), []);
  assert.deepEqual(providerPolicyFindings(policy, qualified), []);
  assert.ok(providerPolicyFindings(qualified, undefined).some((entry) => entry.path === "docs/ARCHITECTURE.md"));
  assert.ok(providerPolicyFindings(policy, "Providers belong in `packages/swift` and `packages/kotlin`.").some((entry) => entry.path === "AGENTS.md"));
  assert.ok(providerPolicyFindings("Providers belong to SSI.", undefined).some((entry) => entry.path === "docs/ARCHITECTURE.md"));
});

test("every descriptor package requires generated coverage, including the five previously omitted packages", () => {
  for (const name of ["identity.did.document.legacy.v1", "identity.did.legacy.v1", "identity.oauth.v1", "identity.presentation.legacy.v1", "identity.trust.revocation.v1"]) {
    const value = fixture([{ name: `${name.replaceAll(".", "/")}/model.proto`, package: name }]);
    assert.deepEqual(check(value), []);
    value.files.pop();
    assert.ok(check(value).some((entry) => entry.rule === "schema-coverage" && entry.symbol === name));
  }
});

test("descriptor options need no runtime module but cannot hide runtime types", () => {
  const options = {
    name: "example/metadata/v1/options.proto", package: "example.metadata.v1",
    extension: [{ extendee: ".google.protobuf.FieldOptions" }],
  };
  const value = fixture([options]);
  value.files.pop();
  assert.deepEqual(check(value), []);
  for (const extra of [
    { messageType: [{ name: "Record" }] },
    { enumType: [{ name: "Kind" }] },
    { extension: [{ extendee: ".example.Record" }] },
  ]) {
    const mixed = fixture([{ ...options, ...extra }]);
    mixed.files.pop();
    assert.ok(check(mixed).some(({ reason }) => reason === "missing-generated-package"));
  }
});

test("missing descriptor inputs, foreign generated packages, private keys and services fail", () => {
  const value = fixture();
  value.index.ownedFiles.add("missing.proto");
  value.files.push("crates/proto/src/generated/buffa/foreign.example.v1.mod.rs");
  value.files.push("crates/proto/src/generated/buffa/identity.keys.v1.mod.rs");
  value.index.files.values().next().value.service = [{ name: "WrongOwner" }];
  const findings = check(value);
  for (const reason of ["missing-descriptor", "foreign-generated-package", "service-in-neutral-schema"]) assert.ok(findings.some((entry) => entry.reason === reason));
});

test("new strings, changed wire tags and stale field records cannot bypass classification", () => {
  const value = fixture();
  assert.deepEqual(check(value), []);
  value.index.fields.set("identity.example.v1.Model.mode", { ...scalar, name: "mode", file: "identity/example/v1/example.proto" });
  assert.ok(check(value).some((entry) => entry.symbol.endsWith(".mode") && entry.rule === "string-value-contract"));
  value.index.fields.get("identity.example.v1.Model.value").number = 99;
  assert.ok(check(value).some((entry) => entry.symbol.endsWith(".value") && entry.rule === "string-value-contract"));
  value.index.fields.delete("identity.example.v1.Model.value");
  assert.ok(check(value).some((entry) => entry.reason === "stale-string-record"));
});

test("a closed value field must reference its actual enum; a string plus a nearby enum fails", () => {
  const value = fixture();
  value.policy.enums.push({ field: "identity.example.v1.Model.value", enum: "identity.example.v1.Mode" });
  assert.ok(check(value).some((entry) => entry.reason === "schema-value-contract-required"));
  const field = value.index.fields.get("identity.example.v1.Model.value");
  Object.assign(field, { type: "TYPE_ENUM", typeName: ".identity.example.v1.Mode" });
  value.policy.strings = [];
  assert.deepEqual(check(value), []);
  field.typeName = ".other.Mode";
  assert.ok(check(value).some((entry) => entry.rule === "enum-value-contract"));
});

test("duplicate shared enums in separate packages and nested messages fail", () => {
  const value = fixture([{ name: "identity/other/v1/other.proto", package: "identity.other.v1", messageType: [{ name: "Nested", enumType: [{ name: "Mode" }] }] }]);
  assert.ok(check(value).some((entry) => entry.rule === "duplicate-value-contract"));
});

const finding = { rule: "serde-model", path: "crates/a/src/model.rs", symbol: "Model", fingerprint: "a".repeat(64) };
const record = { ...finding, id: "model-adapter", status: "policy-binding", basis: "generated-adapter", owner: "SSI schema", evidence: "docs/ARCHITECTURE.md#protobuf-ownership", rationale: "Delegates the schema record.", reviewBy: "2027-01-01" };
const day = "2026-11-17";

test("records are exact, unique, scoped, time bounded and must still be used", () => {
  assert.deepEqual(applyRecords([finding], { records: [record] }, day), []);
  assert.ok(applyRecords([finding], { records: [record] }, day, () => false).some((entry) => entry.reason === "incomplete-or-expired-record"));
  for (const changed of [{ ...record, fingerprint: "b".repeat(64) }, { ...record, reviewBy: "2026-01-01" }, { ...record, owner: "" }, { ...record, basis: "everything" }]) assert.ok(applyRecords([finding], { records: [changed] }, day).length > 0);
  assert.ok(applyRecords([], { records: [record] }, day).some((entry) => entry.reason === "stale-or-invalid-record"));
  assert.ok(applyRecords([finding], { records: [record, record] }, day).some((entry) => entry.reason === "duplicate-record"));
  assert.equal(applyRecords([{ ...finding, path: "crates/b/src/model.rs" }], { records: [record] }, day).length, 2);
});

test("pending and deferred records never count as approval; approvals require evidence", () => {
  for (const status of ["pending", "deferred", "approved"]) assert.ok(applyRecords([finding], { records: [{ ...record, status }] }, day).length > 0);
  assert.deepEqual(applyRecords([finding], { records: [{ ...record, status: "approved", approvedBy: "Repository owner", approvedOn: "2026-11-17", decision: "docs/decisions/example.md" }] }, day), []);
});
