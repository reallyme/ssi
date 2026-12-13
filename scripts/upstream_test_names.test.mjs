// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { upstreamTestNames } from "./upstream_test_names.mjs";

test("shared upstream support modules do not require a test binary owner", () => {
  assert.deepEqual(upstreamTestNames(`
    #[inline(never)]
    pub(super) fn exercise_with_headroom() { assert!(true); }
  `), []);
});

test("upstream Rust and Wasm tests retain ordered names for ownership validation", () => {
  const source = `
    #[test]
    fn roundtrip() {}
    #[cfg(feature = "native")]
    #[test]
    fn rejects_invalid_signature() {}
    #[wasm_bindgen_test]
    async fn wasm_roundtrip() {}
  `;
  const expected = ["roundtrip", "rejects_invalid_signature", "wasm_roundtrip"];
  assert.deepEqual(upstreamTestNames(source), expected);
  assert.deepEqual(upstreamTestNames(source), expected);
});

test("empty upstream files contain no test inventory", () => {
  assert.deepEqual(upstreamTestNames(""), []);
});
