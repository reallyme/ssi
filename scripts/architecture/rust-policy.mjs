// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { basename, dirname, posix } from "node:path";
import { aliasesFor, fingerprint } from "./inspect.mjs";

export const REQUIRED_PUBLIC_ERRORS = Object.freeze([
  "TokenStatusListError", "TrustApiError", "ProtobufForwardingError",
  "CredentialIssueProviderError", "VerificationProvenanceError", "JsonBoundaryError",
  "ProjectionError", "GeneralNameSyntaxError",
]);

export function rustFindings(facts) {
  const findings = [];
  const byPath = new Map(facts.rust.map((entry) => [entry.path, entry]));
  const parents = new Map();
  const edges = [];
  for (const file of facts.rust) {
    for (const observation of file.observations.filter((entry) => entry.rule === "include")) {
      const child = posix.normalize(posix.join(dirname(file.path), observation.detail[0]));
      if (byPath.has(child)) {
        if (parents.has(child)) throw new TypeError("multiple Rust include contexts require explicit analysis");
        parents.set(child, { path: file.path, symbol: observation.symbol }); edges.push({ parent: file.path, child, test: observation.test_only });
      }
    }
    for (const observation of file.observations.filter((entry) => entry.rule === "module")) {
      const [name, explicit] = observation.detail;
      const stem = basename(file.path, ".rs");
      const directory = ["lib", "main", "mod"].includes(stem) ? dirname(file.path) : posix.join(dirname(file.path), stem);
      const candidates = explicit ? [posix.join(dirname(file.path), explicit)] : [posix.join(directory, `${name}.rs`), posix.join(directory, name, "mod.rs")];
      for (const child of candidates.filter((path) => byPath.has(path))) edges.push({ parent: file.path, child, test: observation.test_only });
    }
  }
  // File names are not proof of test-only code. Follow cfg-gated module and
  // include edges; any production consumer keeps a file in the runtime scan.
  const testFiles = new Set();
  for (let changed = true; changed;) {
    changed = false;
    for (const child of new Set(edges.map((edge) => edge.child))) {
      if (!testFiles.has(child) && edges.filter((edge) => edge.child === child).every((edge) => edge.test || testFiles.has(edge.parent))) { testFiles.add(child); changed = true; }
    }
  }
  function imports(file, visited = new Set()) {
    if (visited.has(file.path)) throw new TypeError("cyclic Rust include graph");
    visited.add(file.path);
    const context = parents.get(file.path);
    const parent = byPath.get(context?.path);
    const inherited = parent ? imports(parent, visited).filter((entry) => !entry.scope || context.symbol === entry.scope || context.symbol.startsWith(`${entry.scope}::`)).map((entry) => ({ ...entry, scope: "" })) : [];
    return [...inherited, ...file.uses];
  }
  const packages = facts.manifests.map((entry) => dirname(entry.path)).sort((left, right) => right.length - left.length);
  const owner = (path) => packages.find((entry) => path.startsWith(`${entry}/`)) ?? ".";
  const workspace = new Map(facts.manifests.find((entry) => entry.path === "Cargo.toml")?.dependencies.filter((entry) => entry.kind === "workspace").map((entry) => [entry.alias, entry.package]) ?? []);
  const sharedErrorOwners = new Set(["reallyme-jose", "reallyme-cose"]);
  const sharedAliases = new Map(facts.manifests.map((manifest) => [dirname(manifest.path), new Set(manifest.dependencies.filter((entry) => sharedErrorOwners.has(entry.workspace ? workspace.get(entry.alias) : entry.package)).map((entry) => entry.alias.replaceAll("-", "_")))]));
  const declarations = new Set(facts.rust.flatMap((file) => file.observations.filter((entry) => ["local-enum", "local-type"].includes(entry.rule)).map((entry) => `${owner(file.path)}:${entry.symbol.split("::").at(-1)}`)));
  for (const file of facts.rust) {
    const resolveAlias = aliasesFor({ uses: imports(file) });
    for (const observation of file.observations) {
      if (observation.test_only || testFiles.has(file.path)) continue;
      // This host-only inspector exchanges private CI metadata, not identity
      // wire models. The exact directory is the sole tooling boundary.
      if (file.path.startsWith("scripts/architecture/inspector/")) continue;
      const resolve = (name) => resolveAlias(name, observation.symbol);
      let relevant = false;
      switch (observation.rule) {
        case "serde-model":
          relevant = observation.detail.some((name) => ["Serialize", "Deserialize"].includes(resolve(name).at(-1)));
          break;
        case "serde-adapter":
          relevant = ["Serialize", "Deserialize"].includes(resolve(observation.detail[0]).at(-1));
          break;
        case "json-macro":
          relevant = resolve(observation.detail[0]).join("::") === "serde_json::json";
          break;
        case "json-builder": {
          const path = resolve(observation.detail[0]).join("::");
          relevant = path.startsWith("@method::") || /^serde_json::(?:(?:value::)?Value::Object|(?:map::)?Map::(?:new|default|with_capacity|from|from_iter))$/u.test(path);
          break;
        }
        case "json-serializer":
          relevant = resolve(observation.detail[0])[0] === "serde_json";
          break;
        case "jws-framing": relevant = true; break;
        case "upstream-error-erasure": {
          const source = resolve(observation.detail[0])[0];
          relevant = source === "reallyme_jose" || source === "reallyme_cose" || sharedAliases.get(owner(file.path))?.has(source) === true;
          break;
        }
        case "json-framing": relevant = true; break;
        case "macro-definition": relevant = true; break;
        case "local-error-catch-all": {
          const [source, target, trait] = observation.detail[0].split("|");
          relevant = resolve(trait).at(-1) === "From" && resolve(target).at(-1) === "IdentityCoreErrorReason" && declarations.has(`${owner(file.path)}:${resolve(source).at(-1)}`);
          break;
        }
        default: break;
      }
      if (relevant) findings.push({ rule: observation.rule, path: file.path, symbol: observation.symbol, line: observation.line, fingerprint: fingerprint(observation), detail: observation.detail });
    }
  }
  // Multiple operations in one function are one review unit. Its complete
  // token fingerprint changes if another JSON field or framing step is added.
  return [...new Map(findings.map((entry) => [`${entry.rule}:${entry.path}:${entry.symbol}`, entry])).values()];
}

export function errorMappingFacts(facts, required) {
  const directories = facts.manifests.map((entry) => dirname(entry.path)).sort((left, right) => right.length - left.length);
  const owner = (path) => directories.find((entry) => path.startsWith(`${entry}/`)) ?? ".";
  const declarations = new Map();
  const mappings = new Set();
  for (const file of facts.rust) {
    const resolve = aliasesFor(file);
    for (const observation of file.observations.filter((entry) => !entry.test_only)) {
      if (["local-type", "local-enum"].includes(observation.rule)) declarations.set(`${owner(file.path)}:${observation.symbol.split("::").at(-1)}`, file.path);
      if (observation.rule !== "error-mapping") continue;
      const [source, target, trait] = observation.detail[0].split("|");
      if (resolve(trait, observation.symbol).at(-1) === "From" && resolve(target, observation.symbol).at(-1) === "IdentityCoreErrorReason") mappings.add(`${owner(file.path)}:${resolve(source, observation.symbol).at(-1)}`);
    }
  }
  const findings = rustFindings(facts).filter((entry) => ["local-error-catch-all", "upstream-error-erasure"].includes(entry.rule));
  for (const name of required) {
    const keys = [...declarations.keys()].filter((key) => key.endsWith(`:${name}`));
    if (!keys.length) findings.push({ rule: "error-mapping", path: "crates", symbol: name, reason: "missing-public-error-declaration" });
    for (const key of keys) if (!mappings.has(key)) findings.push({ rule: "error-mapping", path: declarations.get(key), symbol: name, reason: "missing-protobuf-reason-mapping" });
  }
  return { findings, checked: [...mappings].filter((key) => declarations.has(key)).length };
}
