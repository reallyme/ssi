// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const commit = /^[a-f0-9]{40}$/u;
const digest = /^[a-f0-9]{64}$/u;
const sourcePath = /^(?:[A-Za-z0-9_-]+\/)+[A-Za-z0-9_.-]+$/u;
const matchLocation = /^(?:generic-api-key|jwt):[1-9][0-9]{0,5}$/u;

function git(...args) {
  return spawnSync("git", args, { stdio: ["ignore", "pipe", "ignore"], maxBuffer: 1024 * 1024 });
}

function emitFingerprints() {
  const fixtures = JSON.parse(readFileSync(new URL("./reviewed_test_fixture_fingerprints.json", import.meta.url), "utf8"));
  const seen = new Set();
  if (!Array.isArray(fixtures) || fixtures.length > 32 || fixtures.some((fixture) => {
    if (typeof fixture?.path !== "string" || !sourcePath.test(fixture.path) ||
        fixture.path.split("/").some((part) => part === "." || part === "..") || seen.has(fixture.path) ||
        typeof fixture.sha256 !== "string" || !digest.test(fixture.sha256) ||
        !Array.isArray(fixture.matches) || !fixture.matches.length || fixture.matches.length > 64 ||
        fixture.matches.some((match) => typeof match !== "string" || !matchLocation.test(match))) return true;
    seen.add(fixture.path);
    return false;
  })) throw new TypeError("invalid reviewed fixture inventory");

  const result = git("rev-list", "--max-parents=0", "HEAD");
  if (result.error || result.status !== 0) throw new Error("fixture baseline unavailable");
  const root = result.stdout.toString("utf8").trim();
  if (!commit.test(root)) return;

  // A fresh release can change the root commit ID. Exact bytes, path, rule,
  // and line still have to match the reviewed fixture in that root commit.
  for (const fixture of fixtures) {
    const source = git("show", `${root}:${fixture.path}`);
    const actual = source.status === 0 ? createHash("sha256").update(source.stdout).digest("hex") : null;
    source.stdout?.fill(0);
    if (actual !== fixture.sha256) continue;
    for (const location of fixture.matches) process.stdout.write(`${root}:${fixture.path}:${location}\n`);
  }
}

try {
  emitFingerprints();
} catch {
  process.stderr.write("Could not read the reviewed credential test fixture inventory.\n");
  process.exitCode = 1;
}
