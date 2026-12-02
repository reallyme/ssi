// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

const testFunctionPattern = /#\[[^\]]*(?:test|wasm_bindgen_test)[^\]]*\][\s\S]*?\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/gu;

export function upstreamTestNames(source) {
  return Array.from(source.matchAll(testFunctionPattern), (match) => match[1]);
}
