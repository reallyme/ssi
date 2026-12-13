// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// A field-owned guard continues wiping after transfer out of its projection.
// Require the entire closed field set, so an added plain identifying field
// cannot inherit this exception to the outer-destructor requirement.
export function hasGuardedSpkiOwnership(sourcePath, typeName, source) {
  if (sourcePath !== "crates/trust/x509/src/der.rs" || typeName !== "SubjectPublicKeyInfo") {
    return false;
  }
  const fields = source.match(/pub struct SubjectPublicKeyInfo \{([\s\S]*?)\n\}/u)?.[1]
    ?.split("\n")
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("//") && !line.startsWith("#["))
    .join(" ");
  return fields === "pub algorithm: SubjectPublicKeyAlgorithm, pub public_key: GuardedBytes,";
}
