// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { execFileSync } from "node:child_process";
import process from "node:process";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const VERSION_PATTERN = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/u;
const REGISTRY_URL = "https://crates.io/api/v1/crates/";
const MAX_REGISTRY_BYTES = 4 * 1024 * 1024;
const REQUEST_TIMEOUT_MS = 15_000;
const RETRY_DELAYS_MS = [1_000, 2_000, 4_000];
const RETRYABLE_STATUSES = new Set([408, 429, 500, 502, 503, 504]);
const MAX_RETRY_DELAY_MS = 30_000;

export class SemverGateError extends Error {
  constructor(code) {
    super(code);
    this.name = "SemverGateError";
    this.code = code;
  }
}

export function parseVersion(value) {
  if (typeof value !== "string") {
    throw new SemverGateError("invalid-version");
  }
  const match = VERSION_PATTERN.exec(value);
  if (match === null) {
    throw new SemverGateError("invalid-version");
  }
  const parsed = {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
  };
  if (Object.values(parsed).some((part) => !Number.isSafeInteger(part))) {
    throw new SemverGateError("invalid-version");
  }
  return parsed;
}

export function compareVersions(left, right) {
  for (const part of ["major", "minor", "patch"]) {
    if (left[part] < right[part]) return -1;
    if (left[part] > right[part]) return 1;
  }
  return 0;
}

export function requiresApiCompatibilityCheck(planned, published) {
  if (compareVersions(planned, published) < 0) {
    throw new SemverGateError("planned-version-precedes-published-version");
  }
  // A 0.x minor bump is a breaking release in Cargo's compatibility model.
  // cargo-semver-checks intentionally executes zero API checks for that bump,
  // so compiling the old crate only adds a failure mode without coverage.
  return !(
    planned.major > published.major ||
    (planned.major === 0 && published.major === 0 && planned.minor > published.minor)
  );
}

export function publishedVersionFromResponse(body, name) {
  if (
    typeof body !== "object" ||
    body === null ||
    typeof body.crate !== "object" ||
    body.crate === null ||
    typeof name !== "string" || !name ||
    body.crate.id !== name || body.crate.name !== name ||
    typeof body.crate.max_stable_version !== "string"
  ) {
    throw new SemverGateError("invalid-registry-response");
  }
  return parseVersion(body.crate.max_stable_version);
}

// This metadata decides whether the compatibility check can be skipped.
// Limit decompressed bytes even for chunked responses without Content-Length.
// Leaving the async iterator on failure cancels the remaining download.
async function registryDocument(response) {
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let remaining = MAX_REGISTRY_BYTES;
  let text = "";
  try {
    for await (const chunk of response.body) {
      if (chunk.byteLength > remaining) throw new SemverGateError("invalid-registry-response");
      remaining -= chunk.byteLength;
      text += decoder.decode(chunk, { stream: true });
    }
    return JSON.parse(text + decoder.decode());
  } catch {
    throw new SemverGateError("invalid-registry-response");
  }
}

function registryRetryDelay(response, fallback) {
  const retryAfter = response?.headers.get("Retry-After");
  if (retryAfter == null) return fallback;
  const requestedDelay = /^\d+$/u.test(retryAfter)
    ? Number(retryAfter) * 1_000
    : Date.parse(retryAfter) - Date.now();
  return Number.isNaN(requestedDelay) ? fallback : Math.max(fallback, requestedDelay);
}

export async function fetchPublishedVersion(name, { request = fetch, pause = sleep } = {}) {
  const url = `${REGISTRY_URL}${encodeURIComponent(name)}`;
  for (let attempt = 0; ; attempt += 1) {
    let response;
    try {
      response = await request(url, {
        headers: { "User-Agent": "reallyme-ssi-release-semver-check" },
        redirect: "error",
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch {
      // Transport errors use the same retry budget as transient HTTP failures.
    }
    if (response?.status === 200) {
      return publishedVersionFromResponse(await registryDocument(response), name);
    }
    // Release the response stream before retrying or returning an HTTP error.
    await response?.body?.cancel().catch(() => {});
    if (response?.status === 404) return null;
    if (response !== undefined && !RETRYABLE_STATUSES.has(response.status)) {
      throw new SemverGateError("registry-request-failed");
    }
    const fallback = RETRY_DELAYS_MS[attempt];
    if (fallback === undefined) throw new SemverGateError("registry-request-failed");
    const delay = registryRetryDelay(response, fallback);
    // If the registry asks for more time than the retry budget permits, fail
    // instead of issuing another request before its advertised delay.
    if (delay > MAX_RETRY_DELAY_MS) throw new SemverGateError("registry-request-failed");
    await pause(delay);
  }
}

function publicPackages() {
  const metadata = JSON.parse(
    execFileSync("cargo", ["metadata", "--no-deps", "--format-version", "1", "--locked"], {
      encoding: "utf8",
    }),
  );
  if (!Array.isArray(metadata.packages)) {
    throw new SemverGateError("invalid-cargo-metadata");
  }
  return metadata.packages.filter(
    (pkg) => pkg.source === null && (pkg.publish === null || pkg.publish?.length > 0),
  );
}

export async function checkReleaseSemver() {
  const packages = publicPackages();
  if (packages.length === 0) throw new SemverGateError("no-public-packages");
  let checked = 0;
  let breaking = 0;
  let newPackages = 0;
  for (const pkg of packages) {
    if (typeof pkg.name !== "string") throw new SemverGateError("invalid-cargo-metadata");
    const planned = parseVersion(pkg.version);
    const published = await fetchPublishedVersion(pkg.name);
    if (published === null) {
      newPackages += 1;
      continue;
    }
    if (!requiresApiCompatibilityCheck(planned, published)) {
      breaking += 1;
      continue;
    }
    process.stdout.write(`Checking published API compatibility for ${pkg.name}\n`);
    execFileSync("cargo", ["semver-checks", "check-release", "-p", pkg.name], {
      stdio: "inherit",
    });
    checked += 1;
  }
  process.stdout.write(
    `semver gate: ${checked} compatible release checks, ${breaking} breaking release bumps, ${newPackages} first releases\n`,
  );
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  try {
    await checkReleaseSemver();
  } catch (error) {
    process.stderr.write(
      `semver gate failed: ${error instanceof SemverGateError ? error.code : "command-failed"}\n`,
    );
    process.exitCode = 1;
  }
}
