#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { execFileSync } from "node:child_process";
import { realpathSync, statSync } from "node:fs";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const MAX_CARGO_METADATA_BYTES = 33_554_432;
const CARGO_METADATA_TIMEOUT_MS = 120_000;
const MAX_MANIFEST_PATH_CHARACTERS = 4096;

export class ProtoDependencyError extends Error {
  constructor(code) {
    super(code);
    this.name = "ProtoDependencyError";
    this.code = code;
  }
}

const record = (value) => typeof value === "object" && value !== null && !Array.isArray(value);
const fail = (code) => { throw new ProtoDependencyError(code); };

export function cryptoProtoDirectory(metadata) {
  if (!record(metadata) || !Array.isArray(metadata.packages) ||
      metadata.packages.some((entry) => !record(entry))) {
    fail("INVALID_METADATA");
  }
  const packages = metadata.packages.filter((entry) => entry.name === "reallyme-crypto-proto");
  if (packages.length !== 1) fail("AMBIGUOUS_CRYPTO_PACKAGE");
  const [pkg] = packages;
  // Schema generation must consume the same published contract as Cargo.lock.
  // A local override or a second API version would make that contract ambiguous.
  if (pkg.source !== "registry+https://github.com/rust-lang/crates.io-index") {
    fail("UNSUPPORTED_CRYPTO_SOURCE");
  }
  if (typeof pkg.manifest_path !== "string" || pkg.manifest_path.length > MAX_MANIFEST_PATH_CHARACTERS ||
      /[\x00-\x1f\x7f]/u.test(pkg.manifest_path) || !isAbsolute(pkg.manifest_path) ||
      basename(pkg.manifest_path) !== "Cargo.toml") {
    fail("INVALID_CRYPTO_MANIFEST");
  }
  return join(dirname(pkg.manifest_path), "proto");
}

function main() {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  let metadata;
  try {
    metadata = JSON.parse(execFileSync("cargo", [
      "metadata", "--locked", "--all-features", "--format-version", "1",
    ], { cwd: root, encoding: "utf8", maxBuffer: MAX_CARGO_METADATA_BYTES, timeout: CARGO_METADATA_TIMEOUT_MS,
      stdio: ["ignore", "pipe", "pipe"] }));
  } catch {
    fail("CARGO_METADATA_FAILED");
  }
  const source = cryptoProtoDirectory(metadata);
  try {
    if (realpathSync(source) !== join(realpathSync(dirname(source)), "proto") || !statSync(source).isDirectory() ||
        !statSync(join(source, "reallyme/crypto/v1/crypto.proto")).isFile()) {
      fail("CRYPTO_SCHEMA_UNAVAILABLE");
    }
  } catch {
    fail("CRYPTO_SCHEMA_UNAVAILABLE");
  }
  process.stdout.write(`${source}\n`);
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    main();
  } catch (error) {
    const code = error instanceof ProtoDependencyError ? error.code : "DEPENDENCY_RESOLUTION_FAILED";
    process.stderr.write(`protobuf dependency resolution failed: ${code}\n`);
    process.exitCode = 1;
  }
}
