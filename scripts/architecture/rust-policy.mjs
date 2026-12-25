// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { basename, dirname, posix } from "node:path";
import { aliasesFor, fingerprint } from "./inspect.mjs";

export const REQUIRED_PUBLIC_ERRORS = Object.freeze([
  "TokenStatusListError", "TrustApiError", "ProtobufForwardingError",
  "CredentialIssueProviderError", "VerificationProvenanceError", "JsonBoundaryError",
  "ProjectionError", "GeneralNameSyntaxError",
  "RegistrationError", "ConformanceError", "CatalogueError", "IssuerInformationError",
]);

function runtimeContexts(facts) {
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
  return { byPath, parents, testFiles, imports };
}

export function rustFindings(facts) {
  const findings = [];
  const { imports, testFiles } = runtimeContexts(facts);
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
        case "public-serialized-record":
          relevant = observation.detail.some((name) => resolve(name).at(-1) === "Serialize");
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
  return coalesceFindings(findings);
}

export function coalesceFindings(findings) {
  const groups = new Map();
  for (const entry of findings) {
    const key = JSON.stringify([entry.rule, entry.path, entry.symbol]);
    const group = groups.get(key) ?? [];
    group.push(entry);
    groups.set(key, group);
  }
  return [...groups.values()].map((group) => {
    const entry = group.at(-1);
    // Separate serialization and deserialization impls share one type-level
    // binding. Both bodies must invalidate it; repeated calls in a single
    // function contribute that complete function body only once.
    const fingerprints = [...new Set(group.map((value) => value.fingerprint))].sort();
    return fingerprints.length === 1 ? entry : {
      ...entry, fingerprint: fingerprint({ tokens: JSON.stringify(fingerprints) }),
    };
  });
}

export function errorMappingFacts(facts, required) {
  const { imports, testFiles } = runtimeContexts(facts);
  const directories = facts.manifests.map((entry) => dirname(entry.path)).sort((left, right) => right.length - left.length);
  const owner = (path) => {
    const source = facts.nativeOwners?.get(path) ?? path;
    return directories.find((entry) => source.startsWith(`${entry}/`)) ?? ".";
  };
  const declarations = new Map();
  const mappings = new Set();
  const publicErrors = new Set();
  for (const file of facts.rust) {
    if (testFiles.has(file.path)) continue;
    const resolve = aliasesFor({ uses: imports(file) });
    for (const observation of file.observations.filter((entry) => !entry.test_only)) {
      // Displayable field/category enums can derive Error for typed formatting;
      // their enclosing boundary error owns the contextual protobuf mapping.
      if (observation.rule === "public-error" && observation.symbol.endsWith("Error") && file.path.startsWith("crates/") && file.path.includes("/src/") &&
          observation.detail.some((name) => resolve(name, observation.symbol).join("::") === "thiserror::Error")) {
        publicErrors.add(`${owner(file.path)}:${observation.symbol.split("::").at(-1)}`);
      }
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
    for (const key of keys) publicErrors.add(key);
  }
  for (const key of publicErrors) if (!mappings.has(key)) findings.push({ rule: "error-mapping", path: declarations.get(key), symbol: key.split(":").at(-1), reason: "missing-protobuf-reason-mapping" });
  return { findings, checked: [...mappings].filter((key) => declarations.has(key)).length };
}

// The inspector emits a public-error observation for every exported enum
// and struct before classifying errors. Check declarations even when they
// have no Serde derives: native parameters can drift independently of JSON.
export function nativeContractFindings(facts, projections) {
  const { testFiles } = runtimeContexts(facts);
  const suffix = /(?:Request|Response|Input|Output|Payload|Result|Header|Claims|Params|Parameters|Query|Options)$/u;
  const failures = [];
  for (const file of facts.rust) {
    if (!file.path.startsWith("crates/") || !file.path.includes("/src/") ||
        file.path.startsWith("crates/eudi/etsi-eaa-conformance/") ||
        testFiles.has(file.path) || projections.has(file.path)) continue;
    // A deleted schema must also retire its generated source, even if its
    // record names no longer match the public contract naming convention.
    if (file.path.endsWith("_api.rs")) {
      failures.push({ rule: "schema-coverage", path: file.path,
        symbol: "native-api", reason: "orphan-projection" });
      continue;
    }
    for (const observation of file.observations) {
      if (observation.rule !== "public-error" || observation.test_only ||
          !suffix.test(observation.symbol)) continue;
      failures.push({ rule: "schema-coverage", path: file.path, line: observation.line,
        symbol: observation.symbol, reason: "authored-native-contract" });
    }
  }
  return failures;
}
