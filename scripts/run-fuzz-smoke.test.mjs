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

const script = fileURLToPath(new URL("./run-fuzz-smoke.sh", import.meta.url));
const manifest = readFileSync(new URL("../fuzz/Cargo.toml", import.meta.url), "utf8");
const targets = [...manifest.matchAll(/\[\[bin\]\]\s+name = "([a-z0-9_]+)"/gu)].map((match) => match[1]);
const prefix = "SSI";

function invoke({ overrides = {}, failingTarget = "", omitTarget = "", seedCorpus = true, ci = false } = {}) {
  const directory = mkdtempSync(join(tmpdir(), "fuzz-runner-test-"));
  try {
    const bin = join(directory, "bin");
    const log = join(directory, "calls.jsonl");
    mkdirSync(bin);
    for (const target of targets) {
      const corpus = join(directory, "fuzz/corpus", target);
      if (seedCorpus) {
        mkdirSync(corpus, { recursive: true });
        writeFileSync(join(corpus, "seed"), "fixture");
      }
      if (target === omitTarget) continue;
      writeFileSync(join(bin, target), `#!/usr/bin/env node
const fs = require("node:fs");
const args = process.argv.slice(2);
const corpus = args[args.length - 1];
fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify({ target: ${JSON.stringify(target)}, args, corpusFiles: fs.readdirSync(corpus) }) + "\\n");
if (${target === failingTarget}) process.stderr.write("private fuzz output\\n");
process.exit(${target === failingTarget ? 23 : 0});
`, { mode: 0o755 });
    }
    const env = { ...process.env, GITHUB_ACTIONS: String(ci), RUNNER_TEMP: directory, [prefix + "_FUZZ_BINARY_DIRECTORY"]: bin,
      [prefix + "_FUZZ_MAX_TOTAL_TIME"]: "20", ...overrides };
    const result = spawnSync("bash", [script], { cwd: directory, env, encoding: "utf8" });
    let calls = [];
    try { calls = readFileSync(log, "utf8").trim().split("\n").filter(Boolean).map((line) => JSON.parse(line)); }
    catch (error) { if (error.code !== "ENOENT") throw error; }
    const failureLog = ci && failingTarget ? readFileSync(join(directory, `fuzz-${failingTarget}.log`), "utf8") : "";
    return { result, calls, failureLog };
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

test("staged fuzz execution covers every manifest target with corpus and explicit bounds", () => {
  const { result, calls } = invoke();
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(calls.map((call) => call.target).sort(), [...targets].sort());
  for (const call of calls) {
    assert.ok(call.args.includes("-max_total_time=20"));
    assert.ok(call.args.includes("-rss_limit_mb=4096"));
    assert.ok(call.args.includes(`fuzz/corpus/${call.target}`));
    assert.ok(call.corpusFiles.includes("seed"));
  }
});

test("unknown targets and invalid time limits fail without executing a fuzzer", () => {
  for (const overrides of [{ [prefix + "_FUZZ_TARGET"]: "../escape" }, { [prefix + "_FUZZ_MAX_TOTAL_TIME"]: "0" }]) {
    const { result, calls } = invoke({ overrides });
    assert.notEqual(result.status, 0);
    assert.deepEqual(calls, []);
  }
});

test("failed or absent executables fail qualification", () => {
  for (const input of [{ failingTarget: targets[0] }, { omitTarget: targets[0] }]) {
    assert.notEqual(invoke(input).result.status, 0);
  }
});

test("CI preserves fuzz failures without echoing raw reproducer output", () => {
  const { result, failureLog } = invoke({ ci: true, failingTarget: targets[0] });
  assert.equal(result.status, 23);
  assert.doesNotMatch(result.stderr, /private fuzz output/u);
  assert.match(failureLog, /private fuzz output/u);
});

test("targets without curated seeds receive a persistent initial corpus", () => {
  const { result, calls } = invoke({ seedCorpus: false });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(calls.length, targets.length);
  for (const call of calls) {
    assert.ok(call.args.includes(`fuzz/corpus/${call.target}`));
    assert.deepEqual(call.corpusFiles, ["initial"]);
  }
});
