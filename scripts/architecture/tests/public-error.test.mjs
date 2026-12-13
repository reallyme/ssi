// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { inspectSyntax } from "../inspect.mjs";
import { errorMappingFacts } from "../rust-policy.mjs";

const root = fileURLToPath(new URL("../../../", import.meta.url));
function findings(source) {
  const facts = inspectSyntax(root, [{ path: "crates/fixture/src/lib.rs", source }], [{
    path: "crates/fixture/Cargo.toml",
    source: '[package]\nname="fixture"\nversion="0.1.0"\n',
  }]);
  return errorMappingFacts(facts, []).findings;
}

test("new public errors require mappings without joining a fixed inventory", () => {
  for (const derive of ["thiserror::Error", "Problem"]) {
    const errors = findings(`use thiserror::Error as Problem; #[derive(${derive})] pub enum NewBoundaryError { Invalid }`);
    assert.ok(errors.some(({ symbol, reason }) => symbol === "NewBoundaryError" && reason === "missing-protobuf-reason-mapping"));
  }
});

test("borrowed error mappings resolve trait and reason aliases", () => {
  assert.deepEqual(findings(`
    use thiserror::Error;
    use std::convert::From as Convert;
    use contract::IdentityCoreErrorReason as WireReason;
    #[derive(Error)] pub enum NewBoundaryError { Invalid }
    impl Convert<&NewBoundaryError> for WireReason {
      fn from(error: &NewBoundaryError) -> Self { match error { NewBoundaryError::Invalid => Self::Invalid } }
    }
  `), []);
});

test("private errors, contextual field enums and test-only declarations are not new boundaries", () => {
  assert.deepEqual(findings(`
    use thiserror::Error;
    #[derive(Error)] enum InternalError { Invalid }
    #[derive(Error)] pub enum FieldName { Issuer }
    #[cfg(test)] #[derive(Error)] pub enum TestError { Invalid }
  `), []);
});
