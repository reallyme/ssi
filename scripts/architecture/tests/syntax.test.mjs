// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { resolve } from "node:path";
import { inspectSyntax, isAuthoredRust } from "../inspect.mjs";
import { errorMappingFacts, rustFindings } from "../rust-policy.mjs";

const root = resolve(import.meta.dirname, "../../..");
const manifest = { path: "crates/fixture/Cargo.toml", source: '[package]\nname="fixture"\nversion="0.1.0"\n' };
const inspect = (source, additional = []) => inspectSyntax(root, [{ path: "crates/fixture/src/lib.rs", source }, ...additional], [manifest]);
const rules = (facts) => rustFindings(facts).map((entry) => entry.rule);

test("only canonical generated owners are excluded from authored Rust inspection", () => {
  assert.equal(isAuthoredRust("crates/proto/src/generated/buffa/identity.example.v1.rs"), false);
  assert.equal(isAuthoredRust("crates/keys/src/generated/identity.keys.v1.rs"), false);
  assert.equal(isAuthoredRust("crates/fixture/src/generated/model.rs"), true);
  assert.equal(isAuthoredRust("crates/fixture/src/contact_projection.rs"), true);
});

test("derives, aliases, qualified JSON and trait adapters are syntax, not line patterns", () => {
  const facts = inspect(`
    use serde::{Serialize as Out, Deserialize as In};
    use serde_json::{json as object, Map as Members};
    #[derive(Out, In)] struct Model { v: u8 }
    impl serde::Serialize for Model {}
    fn encode() { let _ = object!({"v": 1}); let _ = Members::new(); let _ = ::serde_json::to_vec(&1); }
  `);
  assert.deepEqual(new Set(rules(facts)), new Set(["serde-model", "serde-adapter", "json-macro", "json-builder", "json-serializer"]));
  assert.ok(rules(inspect("fn f(){let mut value = serde_json::Map::default(); value.insert(String::new(), serde_json::Value::Null);}")).includes("json-builder"));
});

test("comments and string contents cannot manufacture or hide imports", () => {
  assert.deepEqual(rules(inspect('/* #[derive(serde::Serialize)] struct Fake; */ fn f(){let _ = "serde_json::json!({})";}')), []);
  assert.ok(rules(inspect('#[cfg_attr(feature="wire", derive(serde::Serialize))] struct Real;')).includes("serde-model"));
});

test("lexical aliases do not shadow imports in sibling modules", () => {
  const facts = inspect('mod a { use serde_json::json as make; fn f(){make!({});} } mod b { use other::json as make; fn f(){make!({});} }');
  assert.deepEqual(rustFindings(facts).filter((entry) => entry.rule === "json-macro").map((entry) => entry.symbol), ["a::f"]);
});

test("cfg(test) is excluded, while any(test, feature) remains production-reachable", () => {
  const facts = inspect('#[cfg(test)] mod tests { #[derive(serde::Serialize)] struct A; } #[cfg(any(test, feature="wire"))] #[derive(serde::Serialize)] struct B;');
  assert.deepEqual(rustFindings(facts).map((entry) => entry.symbol), ["B"]);
  assert.deepEqual(rules(inspect('#![cfg(test)] #[derive(serde::Serialize)] struct C;')), []);
  assert.deepEqual(rules(inspect('#[cfg_attr(test, derive(serde::Serialize))] struct D;')), []);
  assert.ok(rules(inspect('#[cfg_attr(feature="outer", cfg_attr(feature="inner", derive(serde::Serialize)))] struct E;')).includes("serde-model"));
});

test("a test-looking filename cannot bypass the production scan", () => {
  const child = { path: "crates/fixture/src/model_tests.rs", source: "#[derive(serde::Serialize)] struct Model;" };
  assert.ok(rules(inspect("mod model_tests;", [child])).includes("serde-model"));
  assert.deepEqual(rules(inspect("#[cfg(test)] mod model_tests;", [child])), []);
});

test("include fragments inherit imports and cfg ownership", () => {
  const child = { path: "crates/fixture/src/part.rs", source: "#[derive(Out)] struct Model;" };
  assert.ok(rules(inspect('use serde::Serialize as Out; include!("part.rs");', [child])).includes("serde-model"));
  assert.deepEqual(rules(inspect('#[cfg(test)] mod tests { use serde::Serialize as Out; include!("part.rs"); }', [child])), []);
});

test("macro definitions require review even when their expansion is not parsed", () => {
  assert.ok(rules(inspect('macro_rules! hidden { () => { #[derive(Serialize)] struct Model; } }')).includes("macro-definition"));
});

test("manual compact JWS joining, splitting and aliased formatting are caught", () => {
  const facts = inspect(`use std::format as make; fn compact_jws(header: &str, payload: &str, signature: &str) {
    let _ = make!("{header}.{payload}.{signature}"); let _ = [header,payload,signature].join("."); let _ = header.split('.'); }`);
  assert.ok(rules(facts).includes("jws-framing"));
});

test("handwritten JSON formatting is inspected, including aliased macros", () => {
  assert.ok(rules(inspect('use std::format as make; fn f(){let _=make!(r#"{{"value":{}}}"#, 1);}')).includes("json-framing"));
});

test("incremental compact JWS framing cannot bypass the formatting checks", () => {
  assert.ok(rules(inspect("fn compact_jws(){let mut out=String::new();out.push('.');out.push_str(\".\");}")).includes("jws-framing"));
});

test("owned protobuf reason mappings reject wildcard and binding catch-alls", () => {
  for (const pattern of ["_", "other", "other @ _"]) {
    const facts = inspect(`use schema::IdentityCoreErrorReason as Reason; enum Local { A, B } impl From<Local> for Reason { fn from(value: Local) -> Self { match value { Local::A => Self::A, ${pattern} => Self::B } } }`);
    assert.ok(rules(facts).includes("local-error-catch-all"));
  }
  assert.ok(!rules(inspect('enum Local{A,B} impl From<Local> for IdentityCoreErrorReason{fn from(v:Local)->Self{match v{Local::A=>Self::A,Local::B=>Self::B}}}')).includes("local-error-catch-all"));
  assert.ok(rules(inspect('struct Local; impl From<Local> for IdentityCoreErrorReason{fn from(v:Local)->Self{match v.reason(){Reason::A=>Self::A,_=>Self::B}}}')).includes("local-error-catch-all"));
});

test("JOSE and COSE error reasons cannot be discarded by inline mappings", () => {
  for (const owner of ["reallyme_jose", "reallyme_cose"]) {
    for (const binding of ["_", "_error", "failure"]) {
      const facts = inspect(`use ${owner}::verify as check; fn f() { check().map_err(|${binding}| LocalError::InvalidSignature); }`);
      assert.ok(rules(facts).includes("upstream-error-erasure"));
      assert.ok(errorMappingFacts(facts, []).findings.some((entry) => entry.rule === "upstream-error-erasure"));
    }
    assert.ok(!rules(inspect(`fn f(){${owner}::verify().map_err(|error| LocalError::with_reason(error.reason()));}`)).includes("upstream-error-erasure"));
    assert.ok(!rules(inspect(`#[cfg(test)] fn f(){${owner}::verify().map_err(|_| LocalError::InvalidSignature);}`)).includes("upstream-error-erasure"));
  }
  assert.ok(!rules(inspect("fn f(){serde_json::from_str().map_err(|_| LocalError::InvalidJson);}")).includes("upstream-error-erasure"));
});

test("renamed shared dependencies retain the error ownership rule", () => {
  for (const [owner, version] of [["reallyme-jose", "0.7.0"], ["reallyme-cose", "0.4.0"]]) {
    const facts = inspectSyntax(root, [{ path: "crates/fixture/src/lib.rs", source: "fn f(){tokens::verify().map_err(|_| LocalError::InvalidSignature);}" }], [{ path: manifest.path, source: `${manifest.source}\n[dependencies]\ntokens = { package = "${owner}", version = "${version}" }\n` }]);
    assert.ok(rules(facts).includes("upstream-error-erasure"));
  }
});

test("malformed and deeply nested input fail without exposing source literals", () => {
  for (const source of ['fn broken( "private-input"', `fn deep(){${"(".repeat(400)}0${")".repeat(400)}}`]) {
    assert.throws(() => inspect(source), (error) => !error.message.includes("private-input") && error.message.includes("invalid Rust"));
  }
});

test("required public error mappings cannot disappear or hide behind aliases", () => {
  const missing = errorMappingFacts(inspect("pub struct PublicError;"), ["PublicError"]);
  assert.ok(missing.findings.some((entry) => entry.reason === "missing-protobuf-reason-mapping"));
  const facts = inspect("use std::convert::From as Convert; use schema::IdentityCoreErrorReason as Reason; pub struct PublicError; impl Convert<PublicError> for Reason {fn from(_:PublicError)->Self{Self::Invalid}} ");
  assert.deepEqual(errorMappingFacts(facts, ["PublicError"]).findings, []);
});

test("oversized source and excessive fact expansion fail with fixed errors", () => {
  assert.throws(() => inspect("// private-input\n".repeat(40_000)), (error) => error.message.includes("input limit") && !error.message.includes("private-input"));
  const source = `fn ${"identifier".repeat(800)}(){${"item::new();".repeat(1500)}}`;
  assert.throws(() => inspect(source), (error) => error.message.includes("invalid Rust") && !error.message.includes("identifier"));
});

test("fixed wire members cannot hide behind a guarded map or a serializer", () => {
  for (const member of ['"iss".to_string()', 'String::from("exp")', '"cnf".into()', '&"iat"']) {
    assert.ok(rules(inspect(`fn f() { payload.insert(${member}, value); }`)).includes("json-builder"));
  }
  assert.ok(rules(inspect('fn f(){ state.serialize_field("key", &value); }')).includes("json-builder"));
  assert.ok(!rules(inspect("fn f(){ payload.insert(member.name.clone(), value); }")).includes("json-builder"));
});

test("the inspector preserves empty sources and absent repeated facts", () => {
  assert.deepEqual(inspectSyntax(root, [], []), { rust: [], manifests: [] });
  const facts = inspectSyntax(root, [{ path: "src/lib.rs", source: "" }], []);
  assert.deepEqual(facts.rust, [{ path: "src/lib.rs", uses: [], paths: [], observations: [] }]);
});

test("the inspector rejects malformed or oversized source records without logging them", () => {
  const path = "src/lib.rs";
  for (const record of [
    { path },
    { path, source: null },
    { path: "", source: "" },
    { path, source: "", unexpected: "private-marker" },
    { path, source: "private-marker".repeat(20_000) },
  ]) {
    assert.throws(() => inspectSyntax(root, [record], []), (error) =>
      error instanceof TypeError && error.message.includes("architecture syntax inspection failed") &&
      !error.message.includes("private-marker"));
  }
});
