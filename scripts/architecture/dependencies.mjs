// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { dirname, posix } from "node:path";
import { aliasesFor, fingerprint } from "./inspect.mjs";

export function dependencyFindings(facts, policy) {
  const findings = [];
  const workspace = new Map(facts.manifests.find((entry) => entry.path === "Cargo.toml")?.dependencies.filter((entry) => entry.kind === "workspace").map((entry) => [entry.alias, entry]) ?? []);
  const local = new Map(facts.manifests.filter((entry) => entry.name).map((entry) => [entry.name, dirname(entry.path)]));
  const manifests = new Map();
  const used = new Set();
  const sourceNames = new Map(policy.forbidden.map((name) => [name.replaceAll("-", "_"), name]));
  for (const manifest of facts.manifests) {
    const resolved = [];
    for (const declaration of manifest.dependencies) {
      const inherited = declaration.workspace ? workspace.get(declaration.alias) : undefined;
      if (declaration.workspace && !inherited) {
        findings.push({ rule: "dependency", path: manifest.path, symbol: declaration.alias, reason: "unresolved-workspace-dependency" });
        continue;
      }
      const dependency = { ...declaration, package: inherited?.package ?? declaration.package, path: inherited?.path ?? declaration.path, workspaceDefinition: inherited?.definition ?? null };
      resolved.push(dependency);
      used.add(dependency.package);
      if (dependency.package === "thiserror" && declaration.kind !== "workspace" && !declaration.workspace && manifest.path !== "scripts/architecture/inspector/Cargo.toml") findings.push({ rule: "dependency", path: manifest.path, symbol: dependency.alias, reason: "workspace-error-version-required" });
      if (policy.forbidden.includes(dependency.package)) {
        findings.push({ rule: "dependency", path: manifest.path, symbol: dependency.alias, package: dependency.package, reason: "shared-facade-required" });
        continue;
      }
      if (policy.sharedPackages.includes(dependency.package)) {
        if (dependency.path || local.has(dependency.package)) findings.push({ rule: "dependency", path: manifest.path, symbol: dependency.alias, reason: "published-shared-package-required" });
        continue;
      }
      if (local.has(dependency.package)) {
        const base = declaration.workspace ? "." : dirname(manifest.path);
        if (!dependency.path || posix.normalize(posix.join(base, dependency.path)) !== local.get(dependency.package)) findings.push({ rule: "dependency", path: manifest.path, symbol: dependency.alias, reason: "local-package-owner-mismatch" });
        continue;
      }
      const allowed = policy.general.find((entry) => entry.package === dependency.package);
      if (allowed && (allowed.scope === "all" || (allowed.scope === "test" && dependency.kind === "dev-dependencies") || (allowed.scope === "tool" && (allowed.manifests ?? ["scripts/architecture/inspector/Cargo.toml"]).includes(manifest.path)))) continue;
      // Workspace declarations supply defaults, not ownership. Every actual
      // consumer still requires its own exception below.
      if (dependency.kind === "workspace" && policy.narrow.includes(dependency.package)) continue;
      if (policy.narrow.includes(dependency.package)) {
        findings.push({ rule: "dependency-owner", path: manifest.path, symbol: dependency.package, package: dependency.package, kind: dependency.kind, target: dependency.target, fingerprint: fingerprint({ tokens: JSON.stringify(dependency) }), reason: "owner-policy-required" });
      } else {
        findings.push({ rule: "dependency", path: manifest.path, symbol: dependency.alias, package: dependency.package, reason: "unclassified-dependency" });
      }
    }
    manifests.set(manifest.path, resolved);
  }
  for (const entry of policy.general) {
    if (!used.has(entry.package)) findings.push({ rule: "dependency-policy", path: "contracts/architecture/dependencies.json", symbol: entry.package, reason: "unused-allowance" });
  }
  for (const file of facts.rust) {
    const manifest = [...manifests.keys()].filter((path) => path !== "Cargo.toml" && file.path.startsWith(`${dirname(path)}/`)).sort((left, right) => right.length - left.length)[0] ?? "Cargo.toml";
    const declared = new Map((manifests.get(manifest) ?? []).map((entry) => [entry.alias.replaceAll("-", "_"), entry]));
    const localModules = new Set(facts.rust.filter((entry) => entry.path.startsWith(`${dirname(manifest)}/`)).flatMap((entry) => entry.observations.filter((observation) => observation.rule === "module").map((observation) => observation.detail[0])));
    const resolve = aliasesFor(file);
    for (const reference of file.paths) {
      const segments = resolve(reference.segments, reference.symbol);
      // A local binding called `der` or a domain module called `signature`
      // does not refer to the external package with the same spelling.
      if (segments.length < 2 || (!declared.has(segments[0]) && localModules.has(segments[0]))) continue;
      const dependency = declared.get(segments[0]);
      const forbidden = sourceNames.get(segments[0]) ?? (dependency && policy.forbidden.includes(dependency.package) ? dependency.package : undefined);
      if (forbidden) findings.push({ rule: "primitive-reference", path: file.path, symbol: reference.symbol, line: reference.line, package: forbidden, reason: "shared-facade-required" });
    }
  }
  return findings;
}
