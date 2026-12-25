// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

import { nativeContractFindings } from "../rust-policy.mjs";
import assert from "node:assert/strict";
import { test } from "node:test";
import { nativeViews, renderNativeRecord } from "../../native-api.mjs";

const field = { name: "host", label: "LABEL_OPTIONAL", type: "TYPE_STRING" };

test("native records preserve presence, cardinality and field visibility", () => {
  const fields = [{ ...field, proto3Optional: true, oneofIndex: 0 },
    { ...field, name: "addresses", label: "LABEL_REPEATED" }];
  const source = renderNativeRecord("Fixture", { field: fields });
  assert.match(source, /pub host: Option<String>/u);
  assert.match(source, /pub addresses: Vec<String>/u);
  assert.doesNotMatch(renderNativeRecord("MetadataFetchRequest", { field: fields }), /pub host:/u);
});

test("unsupported or ambiguous fields cannot become native parameters", () => {
  for (const change of [{ name: "x: bool" }, { oneofIndex: 0 }, { label: "LABEL_REQUIRED" },
    { type: "TYPE_MESSAGE" }, { typeName: ".a.b.Invalid" }, { type: "TYPE_GROUP" },
    { type: "TYPE_ENUM", typeName: ".a.b.Invalid {}" }]) {
    assert.throws(() => renderNativeRecord("Fixture", { field: [{ ...field, ...change }] }), TypeError);
  }
  assert.throws(() => renderNativeRecord("Fixture", { field: [field, field] }), TypeError);
});

test("native message fields require explicit redaction before rendering", () => {
  const file = { package: "identity.native.v1", messageType: [{ name: "Fixture", field: [field] }] };
  let inspected = false;
  function* files() {
    yield file;
    inspected = true;
  }
  assert.throws(() => nativeViews({ file: files() }), TypeError);
  assert.equal(inspected, false);
});

// Native records are contract declarations even without serialization traits.
test("native declarations require a matching compiled projection", () => {
  const path = "crates/issuer/src/model.rs";
  const record = (symbol, test_only = false) => ({ rule: "public-error", symbol, test_only, line: 7 });
  const facts = { rust: [{ path, observations: [
    record("IssueRequest"), record("Sdk::IssueResult"), record("FixtureInput", true),
    record("ProviderError"), record("VerificationOptions"),
  ] }] };
  assert.deepEqual(nativeContractFindings(facts, new Map()).map((failure) => failure.symbol),
    ["IssueRequest", "Sdk::IssueResult", "VerificationOptions"]);
  assert.deepEqual(nativeContractFindings(facts, new Map([[path, "generated"]])), []);
});

test("removing a native projection requires removing the generated file", () => {
  const path = "crates/issuer/src/issuance_api.rs";
  const facts = { rust: [{ path, observations: [] }] };
  assert.deepEqual(nativeContractFindings(facts, new Map()), [
    { rule: "schema-coverage", path, symbol: "native-api", reason: "orphan-projection" },
  ]);
  assert.deepEqual(nativeContractFindings(facts, new Map([[path, "generated"]])), []);
});
