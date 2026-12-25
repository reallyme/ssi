// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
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

// Each job starts on a fresh runner. The release and package commands also
// verify protobuf sources, even when the policy job has already succeeded.
test("every source gate has its own locked compiler and analysis inputs", () => {
  const gates = new Map([
    ["release-readiness.yml", 1],
    ["crates-package-preflight.yml", 3],
    ["crates-release.yml", 1],
  ]);
  for (const [file, count] of gates) {
    const path = `.github/workflows/${file}`;
    const workflow = context.readPublicWorkflow(path);
    const steps = context.extractWorkflowSteps(path);
    const checks = steps.filter((step) => step.run?.startsWith("node .release-readiness/scripts/run-consumer-check.mjs"));
    assert.equal(checks.length, count, path);
    const field = (step, group, key) => {
      const properties = workflow.block({ value: "", index: step.index, end: step.end }, step.indent + 2);
      return workflow.block(properties.get(group), step.indent + 4).get(key)?.value;
    };
    for (const check of checks) {
      const label = `${file} / ${check.job} / ${check.name}`;
      const before = steps.filter((step) => step.job === check.job && step.index < check.index &&
        step.condition === null && step.continueOnError === null);
      const root = check.workingDirectory ?? ".";
      assert.equal(field(check, "env", "RELEASE_READINESS_CI_CARGO_LOCKS"),
        "${{ vars.RELEASE_READINESS_CI_CARGO_LOCKS }}", label);
      assert.equal(field(check, "env", "RELEASE_READINESS_CI_CARGO_LOCK_SHA256"), undefined, label);
      assert.ok(before.some((step) => step.uses?.startsWith("dtolnay/rust-toolchain@") &&
        field(step, "with", "targets") === "wasm32-unknown-unknown"), label);
      assert.ok(before.some((step) => step.workingDirectory === join(root, ".release-readiness") &&
        step.run === "npm ci --include=dev --ignore-scripts --no-audit --no-fund"), label);
      assert.ok(before.some((step) => (step.workingDirectory ?? ".") === root &&
        step.run === "bash scripts/prepare_readiness.sh"), label);
      const commands = before.filter((step) => (step.workingDirectory ?? ".") === root)
        .flatMap((step) => step.run?.split("\n") ?? []);
      assert.ok(commands.includes("cargo fetch --locked"), label);
      for (const workspace of ["fuzz", "scripts/architecture/generator", "scripts/architecture/inspector"]) {
        assert.ok(commands.includes(`cargo fetch --locked --manifest-path ${workspace}/Cargo.toml`), label);
      }
    }
  }
});

test("release generation pins the interoperability checkout and rejects substituted DID schemas", () => {
  const script = new URL("./prepare_readiness.sh", import.meta.url);
  const workflow = context.readText(".github/workflows/protobuf-ci.yml");
  const revision = /repository: me-id\/didme\n +ref: ([a-f0-9]{40})\n/u.exec(workflow)?.[1];
  assert.ok(revision);
  assert.ok(readFileSync(script, "utf8").includes(`\nrevision=${revision}\n`));

  const root = mkdtempSync(join(tmpdir(), "ssi-input-"));
  try {
    const action = join(root, ".release-readiness/.github/actions/prepare-readiness");
    mkdirSync(action, { recursive: true });
    writeFileSync(join(action, "prepare.sh"), "touch launched\n");
    writeFileSync(join(root, "curl"), `#!/bin/sh
set -eu
while [ "$1" != --output ]; do shift; done
test "$3" = "https://raw.githubusercontent.com/me-id/didme/${revision}/meid/did/v1/did.proto"
printf 'substituted' > "$2"
`, { mode: 0o700 });
    const result = spawnSync("bash", [fileURLToPath(script)], {
      cwd: root, env: { RUNNER_TEMP: root, PATH: `${root}:${process.env.PATH}` }, encoding: "utf8",
    });
    assert.equal(result.status, 1);
    assert.match(result.stdout, /did\.proto: FAILED/u);
    for (const file of ["ssi-did.proto", "launched"]) {
      assert.throws(() => readFileSync(join(root, file)), { code: "ENOENT" });
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
