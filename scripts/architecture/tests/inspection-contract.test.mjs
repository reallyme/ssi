// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { decodeFacts, encodeInventory, inspectionFailure } from "../inspection-contract.mjs";

const decode = (facts) => decodeFacts(Buffer.from(JSON.stringify(facts)));
const invalid = (error) => error instanceof TypeError &&
  error.message === "architecture syntax inspection failed: invalid protocol data";

test("descriptor defaults preserve explicit presence and distinguish absent targets", () => {
  const input = encodeInventory([{ path: "lib.rs", source: "" }], []);
  assert.deepEqual(JSON.parse(input), {
    rust: [{ path: "lib.rs", source: "" }], manifests: [], rustCount: 1, manifestCount: 0,
  });
  const facts = decode({
    rust: [{ path: "lib.rs", observations: [{ rule: "RULE_INCLUDE" }] }],
    manifests: [{ path: "Cargo.toml", dependencies: [{ alias: "lib" }] }],
  });
  assert.deepEqual(facts.rust[0].observations[0], {
    rule: "RULE_INCLUDE", line: 0, symbol: "", tokens: "", detail: [], testOnly: false,
  });
  assert.equal(facts.manifests[0].dependencies[0].workspace, false);
  assert.equal(Object.hasOwn(facts.manifests[0].dependencies[0], "target"), false);
});

test("unrecognized rules and noncanonical locations cannot suppress policy findings", () => {
  for (const changed of [
    { rule: "RULE_FAKE" }, { rule: "RULE_UNSPECIFIED" }, { rule: 1 }, { rule: null },
    { testOnly: "false" }, { test_only: true }, { detail: [1] }, { line: -1 },
    { line: 2 ** 32 }, { line: 1.5 }, { tokens: { secret: "private-marker" } },
  ]) {
    const entry = { rule: "RULE_INCLUDE", ...changed };
    assert.throws(() => decode({ rust: [{ path: "lib.rs", observations: [entry] }] }), invalid);
  }
});

test("malformed facts are rejected without reflecting source text", () => {
  for (const text of [
    String.raw`{"rust":[{"path":"\ud800"}]}`,
    "private-marker", '{"__proto__":{}}', '{"rust":null}', '{"rust":[null]}',
    '{"manifests":[{"dependencies":[{"workspace":1}]}]}', '{"rust":[{"observations":[{}]}]}',
  ]) assert.throws(() => decodeFacts(Buffer.from(text)), invalid);
  assert.throws(() => decodeFacts(Uint8Array.of(0xff)), invalid);
  const nested = "[".repeat(20_000) + "]".repeat(20_000);
  assert.throws(() => decodeFacts(Buffer.from(nested)), invalid);
});

test("duplicate fields cannot overwrite a fact before descriptor validation", () => {
  for (const text of [
    '{"rust":[{"path":"lib.rs"}],"rust":[]}',
    String.raw`{"rust":[],"r\u0075st":[]}`,
    String.raw`{"rust":[{"observations":[{"rule":"RULE_INCLUDE","testOnly":false,"test\u004fnly":true}]}]}`,
  ]) assert.throws(() => decodeFacts(Buffer.from(text)), invalid);
});

test("subprocess output cannot inject source or additional diagnostics", () => {
  for (const stderr of [
    "private-marker",
    "architecture inspection failed: invalid Rust source at input index 0\nprivate-marker",
    "architecture inspection failed: invalid TOML at input index private-marker",
  ]) assert.equal(inspectionFailure(Buffer.from(stderr)).message, "architecture syntax inspection failed");
});

test("source inventory rejects hidden serialization hooks and accessors without calling them", () => {
  let called = false;
  const hook = () => { called = true; return ""; };
  const source = { path: "lib.rs", source: "mod checked;" };
  const hidden = Object.defineProperty({ ...source }, "toJSON", { value: hook });
  const getter = Object.defineProperty({ ...source }, "source", { get: hook });
  for (const value of [hidden, getter]) assert.throws(() => encodeInventory([value], []), invalid);
  assert.equal(called, false);
});
