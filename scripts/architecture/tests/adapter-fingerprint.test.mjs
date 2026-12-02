// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { coalesceFindings } from "../rust-policy.mjs";

const finding = (fingerprint) => ({
  rule: "serde-adapter", path: "crates/fixture/src/json.rs", symbol: "Record", fingerprint,
});

test("changing either adapter direction invalidates the type binding", () => {
  const baseline = coalesceFindings([finding("encode"), finding("decode")])[0].fingerprint;
  assert.notEqual(coalesceFindings([finding("changed"), finding("decode")])[0].fingerprint, baseline);
  assert.notEqual(coalesceFindings([finding("encode"), finding("changed")])[0].fingerprint, baseline);
});

test("operation order and repeated observations do not change the binding", () => {
  const baseline = coalesceFindings([finding("encode"), finding("decode")])[0].fingerprint;
  assert.equal(coalesceFindings([finding("decode"), finding("encode"), finding("decode")])[0].fingerprint, baseline);
  assert.equal(coalesceFindings([finding("encode"), finding("encode")])[0].fingerprint, "encode");
});
