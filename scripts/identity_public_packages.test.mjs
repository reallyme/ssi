// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const root = new URL("../", import.meta.url);
const identityPackages = [
  "reallyme-data-integrity",
  "reallyme-vp-policy",
  "reallyme-did-core",
  "reallyme-did-method-cheqd",
  "reallyme-did-method-jwk",
  "reallyme-did-method-ebsi",
  "reallyme-did-method-ion",
  "reallyme-did-method-key",
  "reallyme-did-method-me",
  "reallyme-did-method-web",
  "reallyme-keys",
  "reallyme-did-api",
  "reallyme-vp-api",
  "reallyme-trust-jades",
  "reallyme-eudi-rp-registration",
];
const metadata = JSON.parse(execFileSync(
  "cargo", ["metadata", "--locked", "--no-deps", "--format-version", "1"],
  { cwd: root, encoding: "utf8" },
));
const byName = new Map(metadata.packages.map((pkg) => [pkg.name, pkg]));
const publicPackages = metadata.packages.filter((pkg) => pkg.publish === null);
const releaseVersion = byName.get("reallyme-credential").version;

test("the fifteen Identity dependencies join the public release without a version split", () => {
  assert.equal(publicPackages.length, 36);
  for (const pkg of publicPackages) {
    assert.ok(pkg.name.startsWith("reallyme-"), pkg.name);
    assert.equal(pkg.version, releaseVersion, pkg.name);
  }
  for (const pkg of metadata.packages) {
    assert.equal(pkg.version, releaseVersion, pkg.name);
  }
  for (const name of identityPackages) {
    const pkg = byName.get(name);
    assert.ok(pkg, name);
    assert.equal(pkg.publish, null, name);
    assert.equal(pkg.version, releaseVersion, name);
  }
  for (const name of ["reallyme-ssi"]) {
    assert.deepEqual(byName.get(name).publish, [], name);
  }
});

test("all public dependencies precede their consumers", () => {
  const output = execFileSync(process.execPath, ["scripts/publish_crates_in_order.mjs", "order"], {
    cwd: root, encoding: "utf8",
  });
  const ordered = [...output.matchAll(/^- (\S+) \S+$/gmu)].map((match) => match[1]);
  assert.equal(ordered.length, publicPackages.length);
  assert.deepEqual(ordered.filter((name) => identityPackages.includes(name)).sort(), [...identityPackages].sort());
  const positions = new Map(ordered.map((name, index) => [name, index]));
  for (const pkg of publicPackages) {
    for (const dependency of pkg.dependencies) {
      if (dependency.path == null || !positions.has(dependency.name)) continue;
      assert.ok(positions.get(dependency.name) < positions.get(pkg.name),
        `${dependency.name} before ${pkg.name}`);
    }
  }
});

test("release archive verification requires the complete approved public set", () => {
  const workflow = readFileSync(new URL(".github/workflows/crates-release.yml", root), "utf8");
  const count = /test "\$archive_count" -eq ([0-9]+)/u.exec(workflow);
  assert.ok(count);
  assert.equal(Number(count[1]), publicPackages.length);
  assert.ok(workflow.includes("node scripts/verify_publication_ledger.mjs --summary"));
  assert.ok(workflow.includes("node reallyme/ssi/scripts/verify_publication_ledger.mjs"));
  const verifier = readFileSync(new URL("scripts/verify_publication_ledger.mjs", root), "utf8");
  assert.match(verifier, /for \(const crate of ledger\.crates\)/u);
  assert.equal(Number(/ledger\.crates\.length !== (\d+)/u.exec(verifier)?.[1]), publicPackages.length);
});

test("the current release packages the full approved set from source", () => {
  const instructions = readFileSync(new URL("docs/CRATES_RELEASE.md", root), "utf8");
  const pins = JSON.parse(readFileSync(new URL("scripts/prepublished_crates.json", root), "utf8"));
  assert.equal(pins.release_version, releaseVersion);
  assert.deepEqual(pins.crates, []);
  assert.ok(instructions.includes(`contains ${publicPackages.length} component packages`));
});

test("the existing public components do not gain a dependency on the additions", () => {
  const additions = new Set(["reallyme-trust-jades", "reallyme-eudi-rp-registration"]);
  for (const pkg of publicPackages) {
    if (additions.has(pkg.name)) continue;
    assert.ok(pkg.dependencies.every((dependency) => !additions.has(dependency.name)), pkg.name);
  }
  const rp = byName.get("reallyme-eudi-rp-registration");
  assert.ok(rp.dependencies.some((dependency) => dependency.name === "reallyme-trust-jades"));
  for (const lane of ["native", "wasm"]) {
    assert.ok(rp.features[lane].includes(`reallyme-trust-jades/${lane}`));
  }
});

test("preflight stages only the complete certified release version", async (t) => {
  const coreUrl = process.env.RELEASE_READINESS_CORE_URL ??
    new URL("../.release-readiness/core.mjs", import.meta.url).href;
  const { createReleaseReadinessContext } = await import(coreUrl);
  const context = createReleaseReadinessContext({
    scriptUrl: new URL("./check_release_readiness.mjs", import.meta.url).href,
  });
  const steps = context.extractWorkflowSteps(".github/workflows/crates-package-preflight.yml");
  const lines = context.readText(".github/workflows/crates-package-preflight.yml").split(/\r?\n/u);
  const stage = steps.find((step) => step.name === "Stage reviewed crate archives");
  assert.equal(typeof stage?.run, "string");
  assert.ok(lines.slice(stage.index, stage.end).join("\n").includes(
    "REVIEWED_VERSION: ${{ needs.verify-source-sha.outputs.release_version }}",
  ));
  const upload = steps.find((step) => step.name === "Upload reviewed crate archives");
  const [metadata, privacy] = steps.slice(steps.indexOf(upload) - 2, steps.indexOf(upload));
  assert.equal(metadata.name, "Verify published dependency metadata");
  assert.equal(metadata.run.trim(),
    'node .release-readiness/scripts/run-consumer-check.mjs --check-package-dependencies crates "$PUBLICATION_PATH"');
  assert.equal(privacy.name, "Verify publication privacy");
  for (const guard of [metadata, privacy]) {
    assert.equal(guard.job, upload.job);
    assert.equal(guard.condition, null);
    assert.equal(guard.workingDirectory, "reallyme/ssi");
    assert.ok(lines.slice(guard.index, guard.end).join("\n").includes(
      "PUBLICATION_PATH: ${{ runner.temp }}/ssi-crate-archives",
    ));
  }
  assert.ok(lines.slice(upload.index, upload.end).join("\n").includes(
    "path: ${{ runner.temp }}/ssi-crate-archives",
  ));

  for (const count of [publicPackages.length, publicPackages.length - 1]) {
    const directory = mkdtempSync(join(tmpdir(), "release-archive-selection-"));
    t.after(() => rmSync(directory, { recursive: true, force: true }));
    const archives = join(directory, "target/package");
    mkdirSync(archives, { recursive: true });
    const expected = publicPackages.slice(0, count).map((pkg) => `${pkg.name}-${releaseVersion}.crate`);
    for (const name of expected) writeFileSync(join(archives, name), "reviewed archive fixture\n");
    for (const pkg of publicPackages) {
      writeFileSync(join(archives, `${pkg.name}-1.2.3.crate`), "different release fixture\n");
    }
    // Execute only the staging step with synthetic files; no upload or Cargo
    // publication command is involved in this workflow contract test.
    const result = spawnSync("bash", ["--noprofile", "--norc", "-c", stage.run], {
      cwd: directory,
      env: { ...process.env, RUNNER_TEMP: directory, REVIEWED_VERSION: releaseVersion },
      encoding: "utf8",
    });
    assert.equal(result.status, count === publicPackages.length ? 0 : 1);
    assert.deepEqual(
      readdirSync(join(directory, "ssi-crate-archives")).sort(),
      count === publicPackages.length ? expected.sort() : [],
    );
  }
});
