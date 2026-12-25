// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

const CRATES_IO_SOURCE = "registry+https://github.com/rust-lang/crates.io-index";
const FACADE_NAME = "reallyme-trust";
const PEER_NAME = "reallyme-credential";
const REQUIRED_FACADE_PEERS = Object.freeze([
  "reallyme-trust-x509",
  "reallyme-trust-core",
  "reallyme-revocation",
  "reallyme-ssi-proto",
]);

export function publicReleaseGraphFailures(metadata) {
  if (!Array.isArray(metadata?.packages)) {
    return ["Cargo metadata omitted package records"];
  }
  const publicPackages = metadata.packages.filter((pkg) => pkg.publish === null);
  const byName = new Map(publicPackages.map((pkg) => [pkg.name, pkg]));
  if (byName.size !== publicPackages.length) {
    return ["public package names are duplicated in the workspace"];
  }
  const facade = byName.get(FACADE_NAME);
  const peer = byName.get(PEER_NAME);
  if (facade === undefined || peer === undefined) {
    return ["trust facade or credential peer is absent from the public package set"];
  }

  const failures = [];
  for (const pkg of publicPackages) {
    if (!pkg.name.startsWith("reallyme-")) {
      failures.push(`${pkg.name} must use the reallyme- package namespace`);
    }
  }
  const peerVersion = peer.version;
  const sameRelease = facade.version === peerVersion;
  if (!sameRelease) {
    failures.push("trust facade must share the workspace release version");
  }

  for (const pkg of metadata.packages) {
    if (pkg.version !== peerVersion) {
      failures.push(`${pkg.name} is ${pkg.version}; workspace release must be ${peerVersion}`);
    }
    if (!Array.isArray(pkg.dependencies)) {
      failures.push(`${pkg.name} has no dependency records`);
      continue;
    }
    const seenFacadePeers = new Set();
    for (const dep of pkg.dependencies) {
      if (byName.has(pkg.name) && dep.source == null && dep.path != null && !byName.has(dep.name)) {
        failures.push(`${pkg.name} depends on unpublished workspace package ${dep.name}`);
      }
      if (byName.has(pkg.name) && dep.source?.startsWith("git+")) {
        failures.push(`${pkg.name} depends on Git package ${dep.name}`);
      }
      if (dep.source?.startsWith("registry+") && dep.name.startsWith("reallyme-") &&
          !/^\^\d+\.\d+\.\d+$/u.test(dep.req)) {
        failures.push(`${pkg.name} must use a caret requirement for ${dep.name}; found ${dep.req}`);
      }
      if (!byName.has(dep.name)) continue;
      if (pkg.name === FACADE_NAME) seenFacadePeers.add(dep.name);
      const compatible = `^${peerVersion}`;
      if (dep.req !== compatible) {
        failures.push(`${pkg.name} requires ${dep.name} ${dep.req}; expected ${compatible}`);
      }
      if (dep.source != null || dep.path == null) {
        failures.push(`${pkg.name} must consume the ${peerVersion} workspace ${dep.name}`);
      }
    }
    if (pkg.name === FACADE_NAME) {
      for (const name of REQUIRED_FACADE_PEERS) {
        if (!seenFacadePeers.has(name)) {
          failures.push(`${pkg.name} is missing required public peer ${name}`);
        }
      }
    }
  }
  return failures;
}

export function publicReleaseVersions(metadata) {
  const packages = metadata.packages ?? [];
  return {
    facadeVersion: packages.find((pkg) => pkg.name === FACADE_NAME)?.version,
    peerVersion: packages.find((pkg) => pkg.name === PEER_NAME)?.version,
  };
}

function sameDependency(left, right) {
  return left.name === right.name && left.rename === right.rename &&
    left.kind === right.kind && left.target === right.target;
}

function sameFeatures(left, right) {
  if (!Array.isArray(left) || !Array.isArray(right) || left.length !== right.length) return false;
  const enabled = new Set(left);
  return left.length === enabled.size && right.every((name) => typeof name === "string" && enabled.delete(name));
}

export function archiveDependencyFailures(source, archive) {
  // Cargo can reorder direct dependencies and enabled features. Match each
  // edge exactly once so a duplicate cannot overwrite a conflicting record.
  const remaining = [...archive.dependencies];
  const failures = [];
  for (const dependency of source.dependencies) {
    const label = `${source.name} archive dependency ${dependency.rename ?? dependency.name}`;
    const index = remaining.findIndex((entry) => sameDependency(entry, dependency));
    if (index === -1) {
      failures.push(`${label} is missing`);
      continue;
    }
    const [packaged] = remaining.splice(index, 1);
    if (packaged.path != null || packaged.source !== CRATES_IO_SOURCE) {
      failures.push(`${label} must resolve from crates.io`);
    }
    // A normalized manifest must not silently activate an optional provider,
    // re-enable its defaults, or drop a required feature such as zeroize.
    if (typeof packaged.optional !== "boolean" || packaged.optional !== dependency.optional ||
        typeof packaged.uses_default_features !== "boolean" ||
        packaged.uses_default_features !== dependency.uses_default_features ||
        !sameFeatures(dependency.features, packaged.features)) {
      failures.push(`${label} changed its feature selection`);
    }
    if (packaged.req !== dependency.req) {
      failures.push(`${label} changed its requirement from ${dependency.req} to ${packaged.req}`);
    }
  }
  for (const dependency of remaining) {
    failures.push(`${source.name} archive introduced dependency ${dependency.rename ?? dependency.name}`);
  }
  return failures;
}
