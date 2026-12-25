// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { existsSync, readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { nativeViews } from "../native-api.mjs";
import { inputProjections } from "../input-projections.mjs";
import { spawnSync } from "node:child_process";
import { inspectRepository } from "./inspect.mjs";
import { dependencyFindings } from "./dependencies.mjs";
import { nativeContractFindings, errorMappingFacts, REQUIRED_PUBLIC_ERRORS, rustFindings } from "./rust-policy.mjs";
import { descriptorIndex, protoFindings } from "./proto.mjs";
import { applyRecords } from "./records.mjs";

const scopes = {
  dependencies: new Set(["dependency", "dependency-owner", "dependency-policy", "primitive-reference", "jws-framing"]),
  proto: new Set(["public-serialized-record", "serde-model", "serde-adapter", "json-builder", "json-macro", "json-framing", "json-serializer", "macro-definition"]),
  errors: new Set(["local-error-catch-all", "upstream-error-erasure"]),
};

export function providerPolicyFindings(architecture, instructions) {
  const findings = [];
  const publicPolicy = "Platform provider selection belongs in the downstream Swift and Kotlin SDK packages.";
  const localPackagePaths = /`([a-z0-9_.-]+\/[a-z0-9_.-]+)\/packages\/swift`\s+and\s+`\1\/packages\/kotlin`/iu;
  for (const [path, text] of [["docs/ARCHITECTURE.md", architecture], ["AGENTS.md", instructions]]) {
    // Local instructions are intentionally ignored by Git. Clean CI checkouts
    // validate the tracked policy; local runs also detect conflicting rules.
    if (text === undefined) continue;
    const statesPublicPolicy = text.replace(/\s+/gu, " ").includes(publicPolicy);
    const namesLocalPackages = path === "AGENTS.md" && localPackagePaths.test(text);
    if (!statesPublicPolicy && !namesLocalPackages) {
      findings.push({ rule: "repository-policy", path, symbol: "provider-selection", reason: "downstream-sdk-owner-required" });
    }
  }
  return findings;
}

export function architectureFindings(root, scope, facts = inspectRepository(root)) {
  const read = (path) => JSON.parse(readFileSync(resolve(root, path), "utf8"));
  const selected = scopes[scope];
  if (!selected) throw new TypeError("unknown architecture check scope");
  const findings = scope === "errors" ? errorMappingFacts(facts, REQUIRED_PUBLIC_ERRORS).findings : rustFindings(facts).filter((entry) => selected.has(entry.rule));
  if (scope === "dependencies") findings.push(...dependencyFindings(facts, read("contracts/architecture/dependencies.json")));
  const register = read("contracts/architecture/records.json");
  const records = { records: register.records.filter((record) => selected.has(record.rule)) };
  const evidenceExists = (reference) => {
    if (typeof reference !== "string") return false;
    const path = resolve(root, reference.split("#")[0]);
    return path.startsWith(`${root}/`) && existsSync(path) && statSync(path).isFile();
  };
  const failures = [];
  const generated = new Set();
  if (scope === "proto") {
    const result = spawnSync("sh", [resolve(root, "scripts/export-architecture-descriptors.sh")], { cwd: root, maxBuffer: 32 * 1024 * 1024, timeout: 120_000 });
    if (result.error || result.status !== 0) throw new TypeError("architecture descriptor compilation failed");
    const descriptors = JSON.parse(result.stdout.toString("utf8"));
    // A path alone never grants an exception. Only byte-identical projection
    // output from the current compiled schema is generated code.
    // Both the plugin output and every Cargo package copy must agree
    // with the current descriptors, independently of generation order.
    const canonical = "crates/proto/native/generated/";
    const copies = (outputs) => new Map([...outputs].flatMap(([path, source]) =>
      [[path, source], [canonical + path, source]]));
    const inputs = copies(inputProjections(descriptors));
    const projections = copies(nativeViews(descriptors));
    for (const path of facts.files) {
      if ((path.startsWith(canonical) || path.endsWith("_projection.rs") && path.includes("/generated/")) &&
          !projections.has(path) && !inputs.has(path)) {
        failures.push({ rule: "schema-coverage", path, symbol: "native-api", reason: "orphan-projection" });
      }
    }
    for (const [path, expected] of inputs) {
      if (facts.files.includes(path) && readFileSync(resolve(root, path), "utf8") === expected) {
        generated.add(path);
      } else {
        failures.push({ rule: "schema-coverage", path, symbol: "protocol-input", reason: "stale-projection" });
      }
    }
    failures.push(...nativeContractFindings(facts, projections));
    for (const [path, expected] of projections) {
      if (!facts.files.includes(path) || readFileSync(resolve(root, path), "utf8") !== expected) {
        failures.push({ rule: "schema-coverage", path, symbol: "native-api", reason: "stale-projection" });
      }
    }
    const owned = facts.files.filter((path) => path.startsWith("crates/proto/proto/") && path.endsWith(".proto")).map((path) => path.slice("crates/proto/proto/".length));
    failures.push(...protoFindings(descriptorIndex(descriptors, owned), facts.files, read("contracts/architecture/fields.json")));
    const instructions = resolve(root, "AGENTS.md");
    failures.push(...providerPolicyFindings(readFileSync(resolve(root, "docs/ARCHITECTURE.md"), "utf8"), existsSync(instructions) ? readFileSync(instructions, "utf8") : undefined));
  }
  const authored = findings.filter((finding) => finding.rule !== "serde-model" || !generated.has(finding.path));
  failures.push(...applyRecords(authored, records, new Date().toISOString().slice(0, 10), evidenceExists));
  return failures.sort((left, right) => `${left.path}:${left.rule}:${left.symbol}`.localeCompare(`${right.path}:${right.rule}:${right.symbol}`));
}

export function checkArchitecture(root, scope) {
  const findings = architectureFindings(root, scope);
  for (const entry of findings) console.error(`${entry.path}:${entry.line ?? 1}: ${entry.rule}: ${entry.symbol} (${entry.reason ?? "review-record-required"})`);
  if (findings.length) process.exitCode = 1;
  else console.log(`architecture ${scope} boundaries passed`);
  return findings.length;
}
