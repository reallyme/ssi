// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { repositoryFiles } from "../inspect.mjs";

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), "architecture-inventory-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const initialized = spawnSync("git", ["init", "--quiet"], { cwd: root });
  assert.equal(initialized.status, 0);
  writeFileSync(join(root, ".gitignore"), "private/\n");
  mkdirSync(join(root, "src"));
  writeFileSync(join(root, "src/lib.rs"), "pub fn current_source() {}\n");
  return root;
}

test("inventory admits new source and excludes ignored backup trees", (t) => {
  const root = fixture(t);
  mkdirSync(join(root, "private/nested"), { recursive: true });
  writeFileSync(join(root, "private/nested/backup.rs"), " ".repeat(262_145));
  assert.deepEqual(repositoryFiles(root), [".gitignore", "src/lib.rs"]);
});

test("inventory retains ignored files that were force-added", (t) => {
  const root = fixture(t);
  mkdirSync(join(root, "private"));
  writeFileSync(join(root, "private/forced.rs"), "pub fn forbidden_source() {}\n");
  const staged = spawnSync("git", ["add", "-f", "--", "private/forced.rs"], { cwd: root });
  assert.equal(staged.status, 0);
  assert.deepEqual(repositoryFiles(root), [".gitignore", "private/forced.rs", "src/lib.rs"]);
});

test("inventory rejects source symlinks", (t) => {
  const root = fixture(t);
  symlinkSync("lib.rs", join(root, "src/linked.rs"));
  assert.throws(() => repositoryFiles(root), /repository-owned files/u);
});
