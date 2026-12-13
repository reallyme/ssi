// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";

import {
  compareVersions,
  fetchPublishedVersion,
  parseVersion,
  publishedVersionFromResponse,
  requiresApiCompatibilityCheck,
  SemverGateError,
} from "./check_release_semver.mjs";

test("a pre-1.0 minor bump does not compile the incompatible baseline", () => {
  assert.equal(
    requiresApiCompatibilityCheck(parseVersion("0.4.0"), parseVersion("0.3.4")),
    false,
  );
});

test("compatible releases retain the API check", () => {
  assert.equal(
    requiresApiCompatibilityCheck(parseVersion("0.4.1"), parseVersion("0.4.0")),
    true,
  );
  assert.equal(
    requiresApiCompatibilityCheck(parseVersion("1.2.0"), parseVersion("1.1.9")),
    true,
  );
  assert.equal(
    requiresApiCompatibilityCheck(parseVersion("0.4.0"), parseVersion("0.4.0")),
    true,
  );
});

test("major releases do not run compatibility checks", () => {
  assert.equal(
    requiresApiCompatibilityCheck(parseVersion("1.0.0"), parseVersion("0.9.9")),
    false,
  );
  assert.equal(
    requiresApiCompatibilityCheck(parseVersion("2.0.0"), parseVersion("1.9.9")),
    false,
  );
});

test("an older planned version fails closed", () => {
  assert.equal(compareVersions(parseVersion("0.3.4"), parseVersion("0.4.0")), -1);
  assert.throws(
    () => requiresApiCompatibilityCheck(parseVersion("0.3.4"), parseVersion("0.4.0")),
    (error) =>
      error instanceof SemverGateError &&
      error.code === "planned-version-precedes-published-version",
  );
});

test("invalid versions fail closed", () => {
  for (const value of ["0.4", "v0.4.0", "00.4.0", "0.4.0-beta", "999999999999999999999.0.0"]) {
    assert.throws(
      () => parseVersion(value),
      (error) => error instanceof SemverGateError && error.code === "invalid-version",
    );
  }
});

test("malformed registry responses fail closed", () => {
  for (const body of [null, {}, { crate: null }, { crate: { max_stable_version: 4 } }]) {
    assert.throws(
      () => publishedVersionFromResponse(body),
      (error) => error instanceof SemverGateError && error.code === "invalid-registry-response",
    );
  }
  assert.deepEqual(publishedVersionFromResponse({ crate: { max_stable_version: "0.3.4" } }), {
    major: 0,
    minor: 3,
    patch: 4,
  });
});

test("transient transport and HTTP errors retry before reading the published version", async () => {
  const delays = [];
  let requests = 0;
  const version = await fetchPublishedVersion("reallyme-ssi", {
    request: async () => {
      requests += 1;
      if (requests === 1) throw new TypeError();
      if (requests === 2) return new Response(null, { status: 503 });
      if (requests === 3) {
        return new Response(null, { status: 429, headers: { "Retry-After": "7" } });
      }
      return Response.json({ crate: { max_stable_version: "0.8.2" } });
    },
    pause: async (delay) => delays.push(delay),
  });
  assert.deepEqual(version, { major: 0, minor: 8, patch: 2 });
  assert.equal(requests, 4);
  assert.deepEqual(delays, [1_000, 2_000, 7_000]);
});

test("a persistently unavailable registry fails closed after the retry budget", async () => {
  const delays = [];
  let requests = 0;
  await assert.rejects(
    fetchPublishedVersion("reallyme-ssi", {
      request: async () => {
        requests += 1;
        return new Response(null, { status: 502 });
      },
      pause: async (delay) => delays.push(delay),
    }),
    (error) => error instanceof SemverGateError && error.code === "registry-request-failed",
  );
  assert.equal(requests, 4);
  assert.deepEqual(delays, [1_000, 2_000, 4_000]);
});

test("a 404 identifies a first release without retrying", async () => {
  const version = await fetchPublishedVersion("reallyme-ssi", {
    request: async () => new Response(null, { status: 404 }),
    pause: async () => assert.fail("a registry 404 must not retry"),
  });
  assert.equal(version, null);
});

test("permanent failures and registry delays beyond the budget fail without retrying", async () => {
  for (const response of [
    new Response(null, { status: 403 }),
    new Response(null, { status: 429, headers: { "Retry-After": "60" } }),
    new Response(null, { status: 503, headers: { "Retry-After": "Thu, 01 Jan 2099 00:00:00 GMT" } }),
  ]) {
    await assert.rejects(
      fetchPublishedVersion("reallyme-ssi", {
        request: async () => response,
        pause: async () => assert.fail("the registry request must not retry"),
      }),
      (error) => error instanceof SemverGateError && error.code === "registry-request-failed",
    );
  }
});

test("malformed successful responses fail without retrying", async () => {
  await assert.rejects(
    fetchPublishedVersion("reallyme-ssi", {
      request: async () => new Response("invalid JSON"),
      pause: async () => assert.fail("malformed registry metadata must not retry"),
    }),
    (error) => error instanceof SemverGateError && error.code === "invalid-registry-response",
  );
});
