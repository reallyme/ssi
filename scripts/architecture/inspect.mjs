// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { readdirSync, readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { decodeFacts, encodeInventory, inspectionFailure } from "./inspection-contract.mjs";

const MAX_ARCHITECTURE_SOURCE_BYTES = 262_144;

export function repositoryFiles(root) {
  // Git owns the publication boundary. Include untracked source and force-added
  // files, while keeping ignored local backups out of syntax inspection.
  const listed = spawnSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], {
    cwd: root,
    encoding: "utf8",
    maxBuffer: 128 * 1024 * 1024,
  });
  if (listed.error || listed.status !== 0) throw new TypeError("architecture file inventory failed");
  const admitted = new Set(listed.stdout.split("\0").filter(Boolean));
  const parents = new Set();
  for (const path of admitted) {
    const components = path.split("/");
    components.pop();
    while (components.length > 0) {
      parents.add(components.join("/"));
      components.pop();
    }
  }
  const output = [];
  function visit(directory) {
    for (const entry of readdirSync(resolve(root, directory), { withFileTypes: true })) {
      const path = directory ? `${directory}/${entry.name}` : entry.name;
      if (!admitted.has(path) && !parents.has(path)) continue;
      if (entry.isSymbolicLink()) throw new TypeError("architecture inputs must be repository-owned files");
      if (entry.isDirectory()) visit(path);
      else if (entry.isFile()) output.push(path);
    }
  }
  visit("");
  return output.sort();
}

export function inspectSyntax(root, rust, manifests) {
  const result = spawnSync("cargo", ["run", "--quiet", "--locked", "--manifest-path", resolve(root, "scripts/architecture/inspector/Cargo.toml")], {
    cwd: root,
    input: encodeInventory(rust, manifests),
    maxBuffer: 128 * 1024 * 1024,
    timeout: 120_000,
  });
  if (result.error || result.status !== 0) {
    throw inspectionFailure(result.stderr);
  }
  const facts = decodeFacts(result.stdout);
  // Schema validity alone cannot detect omitted, duplicated or reordered files.
  for (const [key, inputs] of [["rust", rust], ["manifests", manifests]]) {
    const rows = facts[key];
    if (!Array.isArray(rows) || rows.length !== inputs.length ||
        rows.some((row, index) => row.path !== inputs[index].path)) {
      throw new TypeError("architecture inspection inventory mismatch");
    }
  }
  for (const file of facts.rust) {
    for (const entry of file.paths) restoreLocation(entry);
    for (const entry of file.observations) {
      restoreLocation(entry);
      entry.rule = entry.rule.slice("RULE_".length).toLowerCase().replaceAll("_", "-");
    }
  }
  for (const manifest of facts.manifests) {
    manifest.name ??= null;
    // Adapter fingerprints include the original declaration field order.
    manifest.dependencies = manifest.dependencies.map((dependency) => ({
      definition: dependency.definition, alias: dependency.alias, package: dependency.package,
      kind: dependency.kind, target: dependency.target ?? null,
      workspace: dependency.workspace, path: dependency.path ?? null,
    }));
  }
  return facts;
}

function restoreLocation(entry) {
  entry.test_only = entry.testOnly;
}

export function isAuthoredRust(path) {
  return path.endsWith(".rs") &&
    !path.startsWith("crates/proto/src/generated/") &&
    !/^scripts\/architecture\/inspector\/src\/generated\/(?:mod|ssi\.inspection\.v1\.(?:mod|syntax))\.rs$/u.test(path) &&
    !path.startsWith("crates/keys/src/generated/") &&
    path !== "crates/delivery/contact/core/src/cbor/contact_projection.rs";
}

export function inspectRepository(root) {
  const files = repositoryFiles(root);
  const input = (path) => {
    if (statSync(resolve(root, path)).size > MAX_ARCHITECTURE_SOURCE_BYTES) throw new TypeError("architecture source size limit exceeded");
    return { path, source: readFileSync(resolve(root, path), "utf8") };
  };
  // A plugin artifact belongs to the Cargo package that actually includes
  // its bytes. Establish that relationship before resolving any error type.
  const nativeOwners = new Map();
  const canonical = "crates/proto/native/generated/";
  const inventory = new Set(files);
  for (const path of files) {
    if (!path.startsWith(canonical)) continue;
    const target = path.slice(canonical.length);
    if (!inventory.has(target) || input(path).source !== input(target).source) {
      throw new TypeError("Native projection differs from the packaged source");
    }
    nativeOwners.set(path, target);
  }
  return {
    nativeOwners,
    files,
    ...inspectSyntax(root, files.filter(isAuthoredRust).map(input), files.filter((path) => path.endsWith("Cargo.toml")).map(input)),
  };
}

export function fingerprint(observation) {
  return createHash("sha256").update(observation.tokens).digest("hex");
}

export function aliasesFor(facts) {
  return function resolvePath(text, symbol = "") {
    const visible = facts.uses.filter((entry) => !entry.scope || symbol === entry.scope || symbol.startsWith(`${entry.scope}::`));
    const aliases = new Map(visible.sort((left, right) => (left.scope?.length ?? 0) - (right.scope?.length ?? 0)).map((entry) => [entry.local, entry.path]));
    const segments = Array.isArray(text) ? [...text] : text.split("::");
    const visited = new Set();
    while (aliases.has(segments[0]) && !visited.has(segments[0])) {
      visited.add(segments[0]);
      const replacement = aliases.get(segments[0]);
      segments.splice(0, 1, ...replacement);
    }
    return segments;
  };
}
