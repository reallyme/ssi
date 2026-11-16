// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { hasGuardedSpkiOwnership } from "./check_guarded_spki_ownership.mjs";

const path = "crates/trust/x509/src/der.rs";
const typeName = "SubjectPublicKeyInfo";
const projection = `pub struct SubjectPublicKeyInfo {
    /// Closed, non-identifying algorithm enum.
    #[zeroize(skip)]
    pub algorithm: SubjectPublicKeyAlgorithm,
    /// Identifying bytes retain their owner during transfer.
    pub public_key: GuardedBytes,
}`;

test("guarded SPKI ownership requires the complete closed projection", () => {
  assert.equal(hasGuardedSpkiOwnership(path, typeName, projection), true);
  for (const unguarded of [
    projection.replace("GuardedBytes", "Vec<u8>"),
    projection.replace("GuardedBytes", "String"),
    projection.replace("SubjectPublicKeyAlgorithm,", "String,"),
    projection.replace("\n}", "\n    pub identifier: String,\n}"),
    projection.replace("\n}", "\n    identifier: String,\n}"),
    "",
  ]) {
    assert.equal(hasGuardedSpkiOwnership(path, typeName, unguarded), false);
  }
  assert.equal(hasGuardedSpkiOwnership("other.rs", typeName, projection), false);
  assert.equal(hasGuardedSpkiOwnership(path, "Other", projection), false);
});
