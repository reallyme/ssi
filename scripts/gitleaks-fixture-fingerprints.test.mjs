// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const fixturePath = "crates/oauth/tests/federation_fixtures/anchor-rs256.jwt";
const fixtureBytes = readFileSync(new URL(`../${fixturePath}`, import.meta.url));
const script = fileURLToPath(new URL("./gitleaks-fixture-fingerprints.mjs", import.meta.url));
const sourceRoot = fileURLToPath(new URL("../", import.meta.url));
const gitOptions = { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] };

test("only the reviewed bytes receive an exception for the initial commit", (t) => {
  const directory = mkdtempSync(join(tmpdir(), "credential-fixture-fingerprints-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const git = (...args) => execFileSync("git", ["-C", directory, ...args], gitOptions).trim();
  const sourceGit = (format) => execFileSync("git", ["-C", sourceRoot, "show", "-s", `--format=${format}`, "HEAD"], gitOptions).trim();
  const fingerprints = () => execFileSync(process.execPath, [script], { ...gitOptions, cwd: directory }).trim();
  const fixture = join(directory, fixturePath);
  mkdirSync(dirname(fixture), { recursive: true });
  git("init", "--quiet", "--object-format=sha1");
  git("config", "user.name", sourceGit("%an"));
  git("config", "user.email", sourceGit("%ae"));
  git("config", "core.hooksPath", "/dev/null");

  writeFileSync(fixture, fixtureBytes);
  git("add", "--", fixturePath);
  git("commit", "--no-gpg-sign", "-qm", "Reviewed fixture");
  const expected = `${git("rev-parse", "HEAD")}:${fixturePath}:jwt:1`;
  assert.equal(fingerprints(), expected);

  writeFileSync(fixture, Buffer.concat([fixtureBytes, Buffer.from("changed fixture\n")]));
  git("add", "--", fixturePath);
  git("commit", "--no-gpg-sign", "-qm", "Inject a changed fixture");
  assert.equal(fingerprints(), expected);

  git("checkout", "--quiet", "--orphan", "changed-fixture");
  git("commit", "--no-gpg-sign", "-qm", "New root with an unreviewed fixture");
  assert.equal(fingerprints(), "");
});
