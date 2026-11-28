// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const coreUrl = process.env.RELEASE_READINESS_CORE_URL ??
  new URL("../.release-readiness/core.mjs", import.meta.url).href;
const { createReleaseReadinessContext } = await import(coreUrl);
const context = createReleaseReadinessContext({
  scriptUrl: new URL("./check_release_readiness.mjs", import.meta.url).href,
});
const publicationSteps = context.extractWorkflowSteps(".github/workflows/crates-release.yml");
const publish = publicationSteps.find((step) => step.job === "publish" && step.name === "Publish crates in reviewed dependency order");
const requireSuccess = publicationSteps.find((step) => step.job === "publish" && step.name === "Require successful crate publication");
assert.equal(typeof publish?.run, "string");
assert.equal(typeof requireSuccess?.run, "string");

for (const code of [0, 17]) {
  test(`publication status ${code} survives the checked ledger upload boundary`, () => {
    const root = mkdtempSync(join(tmpdir(), "release-publication-status-"));
    try {
      mkdirSync(join(root, "scripts"));
      writeFileSync(join(root, "scripts/publish_crates_in_order.mjs"), `process.exitCode = ${code};\n`);
      const output = join(root, "output");
      // Only a synthetic command is executed in this fixture. It cannot call
      // Cargo or publish anything, while exercising the workflow's actual shell.
      const result = spawnSync("bash", ["--noprofile", "--norc", "-e", "-o", "pipefail", "-c", publish.run], {
        cwd: root, env: { ...process.env, GITHUB_OUTPUT: output }, encoding: "utf8",
      });
      assert.equal(result.status, 0, result.stderr);
      assert.equal(readFileSync(output, "utf8"), `exit_code=${code}\n`);
      const gate = spawnSync("bash", ["--noprofile", "--norc", "-e", "-c", requireSuccess.run], {
        cwd: root, env: { ...process.env, PUBLICATION_EXIT_CODE: String(code) }, encoding: "utf8",
      });
      assert.equal(gate.status, code === 0 ? 0 : 1);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
}

test("release artifact privacy checks immediately precede every package upload", () => {
  for (const path of [".github/workflows/crates-package-preflight.yml", ".github/workflows/crates-release.yml"]) {
    const allSteps = context.extractWorkflowSteps(path);
    for (const step of allSteps.filter((step) => /^actions\/upload-artifact@/u.test(step.uses ?? ""))) {
      const steps = allSteps.filter((candidate) => candidate.job === step.job);
      const guard = steps[steps.indexOf(step) - 1];
      assert.equal(guard.name, "Verify publication privacy");
      assert.equal(guard.condition, null);
      assert.equal(step.condition, null);
      assert.equal(guard.run.trim(), 'node .release-readiness/scripts/repository-privacy.mjs --artifact "$PUBLICATION_PATH"');
    }
  }
});
