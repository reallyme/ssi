// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { inspectSyntax } from "../inspect.mjs";
import { rustFindings } from "../rust-policy.mjs";
import { applyRecords } from "../records.mjs";

const root = fileURLToPath(new URL("../../../", import.meta.url));

test("public Rust records cannot own serialization through an external-wire allowance", () => {
  const facts = inspectSyntax(root, [{ path: "crates/fixture/src/lib.rs", source:
    "use serde::Serialize as Emit; #[derive(Emit)] pub struct Record { pub name: String }",
  }], [{ path: "crates/fixture/Cargo.toml", source: '[package]\nname="fixture"\nversion="0.1.0"' }]);
  const finding = rustFindings(facts).find(({ rule }) => rule === "public-serialized-record");
  assert.ok(finding);
  const failures = applyRecords([finding], { records: [{ ...finding,
    id: "public-record", status: "policy-binding", basis: "external-wire",
    rationale: "An external format still needs a schema-owned public record.",
    owner: "Contract maintainers", evidence: "schema.proto", reviewBy: "2099-01-01",
  }] }, "2026-12-01");
  assert.ok(failures.some(({ reason }) => reason === "schema-owned-serialized-record-required"));
});
