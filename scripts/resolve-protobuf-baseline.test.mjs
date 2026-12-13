// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const repository = fileURLToPath(new URL("../", import.meta.url));
const resolver = fileURLToPath(new URL("./resolve-protobuf-baseline.sh", import.meta.url));
const schema = "crates/proto/proto";

test("uses the reviewed root before the first release tag and the release tag afterward", (t) => {
  const directory = mkdtempSync(join(tmpdir(), "protobuf-baseline-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const sourceGit = (args) => execFileSync("git", ["-C", repository, ...args], { encoding: "utf8" }).trim();
  const git = (...args) => execFileSync("git", ["-C", directory, ...args], { encoding: "utf8" }).trim();
  const fixtureResolver = join(directory, "resolve-protobuf-baseline.sh");
  const resolve = () => spawnSync("sh", [fixtureResolver], { cwd: directory, encoding: "utf8" });

  git("init", "--quiet", "--object-format=sha1");
  git("config", "user.name", sourceGit(["show", "-s", "--format=%an", "HEAD"]));
  git("config", "user.email", sourceGit(["show", "-s", "--format=%ae", "HEAD"]));
  git("config", "core.hooksPath", "/dev/null");
  mkdirSync(join(directory, schema), { recursive: true });
  writeFileSync(join(directory, schema, "fixture.proto"), 'syntax = "proto3";\n');
  git("add", schema);
  git("commit", "--no-gpg-sign", "-qm", "Reviewed schema fixture");
  const root = git("rev-parse", "HEAD");
  const fixtureTree = git("rev-parse", `HEAD:${schema}`);
  const source = readFileSync(resolver, "utf8");
  const pin = /^(readonly initial_schema_tree=")[a-f0-9]{40}"$/mu;
  assert.match(source, pin);
  writeFileSync(fixtureResolver, source.replace(pin, (_, prefix) => `${prefix}${fixtureTree}"`));
  assert.equal(resolve().stdout.trim(), root);

  writeFileSync(join(directory, schema, "additional.proto"), 'syntax = "proto3";\n');
  git("add", schema);
  git("commit", "--no-gpg-sign", "-qm", "Schema change fixture");
  const tagged = git("rev-parse", "HEAD");
  assert.equal(resolve().stdout.trim(), root);
  git("tag", "reallyme-ssi-v0.9.0");
  git("commit", "--no-gpg-sign", "--allow-empty", "-qm", "Post-release fixture");
  assert.equal(resolve().stdout.trim(), tagged);

  git("tag", "-d", "reallyme-ssi-v0.9.0");
  git("checkout", "--quiet", "--orphan", "unreviewed-fixture");
  git("commit", "--no-gpg-sign", "-qm", "Unreviewed root fixture");
  const rejected = resolve();
  assert.equal(rejected.status, 1);
  assert.equal(rejected.stdout, "");
  assert.match(rejected.stderr, /reviewed initial schema/u);
});
