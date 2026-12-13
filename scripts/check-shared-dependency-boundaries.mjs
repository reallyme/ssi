#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { checkArchitecture } from "./architecture/check.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const failures = [];

function read(path) {
  return readFileSync(resolve(root, path), "utf8");
}

function requireText(path, needle) {
  if (!read(path).includes(needle)) {
    failures.push(`${path}: missing ${JSON.stringify(needle)}`);
  }
}

// TOML and Rust syntax inspection covers renamed dependencies, every Cargo
// table, qualified expressions, nested imports, aliases, and macro tokens.
checkArchitecture(root, "dependencies");

requireText("crates/trust/x509/src/signature.rs", "reallyme_crypto");
requireText("crates/trust/x509/src/signature.rs", "verify_rsa_pkcs1v15");
requireText("crates/trust/x509/src/signature.rs", "ecdsa_explicit::verify(");
requireText("crates/trust/wasm/src/verifier.rs", "verify_chain_signatures_pure_rust");
requireText("crates/envelopes/mdoc/Cargo.toml", "reallyme-cose");
requireText("crates/envelopes/jwt_vc/Cargo.toml", "reallyme-jose");
requireText("crates/envelopes/sd_jwt/Cargo.toml", "reallyme-jose");

// DID profiles own identifier policy; base conversion and canonical codec
// prefixes belong to the shared codec implementation.
for (const method of ["key", "cheqd", "ebsi"]) {
  const source = `crates/did/methods/${method}/src/method.rs`;
  requireText(source, "reallyme_codec");
  if (/\bBASE58_ALPHABET\b|\bfn\s+(?:base58_(?:encode|decode|value)|(?:encode|decode)_varint)\b/u.test(read(source))) {
    failures.push(`${source}: duplicates base58btc or multicodec primitives owned by reallyme-codec`);
  }
}
requireText("crates/did/methods/key/src/method.rs", "lookup_prefix");
requireText("crates/did/methods/key/src/method.rs", "prefix_for_name");

requireText("crates/trust/x509/src/model/key_identifier.rs", "subject_key_identifier_sha1");
requireText("crates/revocation/src/ocsp/native/bind_response.rs", "operations::constant_time::equal");
requireText("crates/revocation/src/crl_openssl/read_crl_der.rs", "frame_prefix");
requireText("crates/eudi/etsi-eaa-conformance/src/pid_claims.rs", "base64_to_bytes");
requireText("crates/envelopes/data_integrity/src/suites/es256_jws_cid_2025/source/sign.rs", "sign_es256_jws");
requireText("crates/eudi/rp-registration/src/wrprc/proof.rs", "authenticate_compact_jades(");
requireText("crates/eudi/rp-registration/src/wrprc/proof.rs", "&JoseJadesVerifier");
requireText("crates/trust/jades/src/verify_jose.rs", "verify_es256_jws_and_decode_authenticated_parts(");
for (const source of [
  "crates/envelopes/data_integrity/src/suites/es256_jws_cid_2025/source/sign.rs",
  "crates/envelopes/data_integrity/src/suites/es256_jws_cid_2025/source/verify.rs",
  "crates/eudi/rp-registration/src/wrprc/proof.rs",
  "crates/trust/jades/src/verify_jose.rs",
]) {
  if (/\.split\('\.'\)|\bjoin_segments\b|\bp256_ecdsa_der_to_jose_signature\b/u.test(read(source))) {
    failures.push(`${source}: duplicates compact JWS mechanics owned by reallyme-jose`);
  }
}
if (/\bfn\s+base64_value\b/u.test(read("crates/eudi/etsi-eaa-conformance/src/pid_claims.rs"))) {
  failures.push("PID portrait validation must use the shared Base64 decoder");
}

requireText("crates/eudi/rp-registration/src/wrprc/proof/cose.rs", "reallyme_cose::sign1::build_sign1_signature_structure");
for (const source of [
  "crates/oauth/src/dpop.rs",
  "crates/delivery/siop/verifier/src/subject_binding.rs",
  "crates/envelopes/sd_jwt/src/holder_binding.rs",
]) {
  requireText(source, "reallyme_jose::jwk::thumbprint_sha256");
  if (read(source).includes("JwkThumbprintProjection")) failures.push(`${source}: canonical RFC 7638 serialization belongs to JOSE`);
}
requireText("crates/delivery/contact/core/src/cbor/projection.rs", "reallyme_codec::cbor::general");
if (/ciborium|BoundedWriter|from_reader_with_buffer/u.test(read("crates/delivery/contact/core/src/cbor.rs"))) failures.push("contact CBOR byte mechanics must use Codec");

if (failures.length > 0) {
  for (const failure of failures) {
    console.error(`shared dependency boundary check failed: ${failure}`);
  }
  process.exit(1);
}

if (!process.exitCode) console.log("shared dependency boundary checks passed");
