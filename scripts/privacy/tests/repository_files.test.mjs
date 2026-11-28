// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { devNull, tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { repositorySourcePaths } from "../repository_files.mjs";

function fixture(run) {
  const root = mkdtempSync(join(tmpdir(), "repository-privacy-paths-"));
  try {
    const git = (...args) => {
      const result = spawnSync("git", ["-C", root, ...args]);
      assert.equal(result.status, 0);
    };
    git("init", "--quiet");
    git("config", "core.excludesFile", devNull);
    writeFileSync(join(root, ".gitignore"), "AGENTS.md\n.local/\n**/generated/**\n!src/generated/\n!src/generated/**\n");
    mkdirSync(join(root, ".local"));
    writeFileSync(join(root, ".local/private.rs"), "local file without a public header");
    writeFileSync(join(root, "AGENTS.md"), "local instructions");
    writeFileSync(join(root, "public.rs"), "public source");
    git("add", ".gitignore", "public.rs");
    run(root, git);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test("source policies do not walk ignored local files", () => {
  fixture((root) => {
    assert.deepEqual(repositorySourcePaths(root), [".gitignore", "public.rs"]);
  });
});

test("force-added local paths remain outside source-header inspection", () => {
  fixture((root, git) => {
    git("add", "-f", "AGENTS.md", ".local/private.rs");
    mkdirSync(join(root, "src/generated"), { recursive: true });
    writeFileSync(join(root, "src/generated/model.rs"), "public generated contract");
    assert.deepEqual(repositorySourcePaths(root), [".gitignore", "public.rs", "src/generated/model.rs"]);
  });
});
