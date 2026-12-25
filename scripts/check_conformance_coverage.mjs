#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const requirementsDir = resolve(root, "conformance/requirements");
const externalImplementationPrefixes = ["reallyme-cose/", "reallyme-jose/"];
const externalImplementationSymbolPrefixes = [
  "reallyme_cose::",
  "reallyme_crypto::",
  "reallyme_jose::",
  "reallyme-codec::",
];

const fail = (message) => {
  console.error(`conformance coverage check failed: ${message}`);
  process.exit(1);
};

const readJson = (relativePath) => {
  const absolutePath = resolve(root, relativePath);
  try {
    return JSON.parse(readFileSync(absolutePath, "utf8"));
  } catch {
    fail(`${relativePath} is not valid JSON`);
  }
};

const requireArray = (record, field, path) => {
  const value = record[field];
  if (!Array.isArray(value)) {
    fail(`${path}:${record.id} field ${field} must be an array`);
  }
  return value;
};

if (!existsSync(resolve(root, "conformance/upstream/sources.lock"))) {
  fail("conformance/upstream/sources.lock is missing");
}

const sources = readJson("conformance/upstream/sources.lock");
if (!Array.isArray(sources.sources) || sources.sources.length === 0) {
  fail("conformance/upstream/sources.lock must list normative sources");
}
const sourceIds = new Set();
for (const source of sources.sources) {
  if (typeof source.id !== "string" || source.id.length === 0) {
    fail("conformance/upstream/sources.lock contains a source without an id");
  }
  if (sourceIds.has(source.id)) {
    fail(`source ${source.id} appears more than once`);
  }
  sourceIds.add(source.id);
}

const upstream = readJson("conformance/upstream/tests.json");
if (upstream.schema !== "reallyme.identity.conformance.upstream.v2") {
  fail("conformance/upstream/tests.json has an unexpected schema");
}
if (!Array.isArray(upstream.sources) || upstream.sources.length === 0) {
  fail("conformance/upstream/tests.json must list vector sources");
}
const upstreamTestNames = new Set();
const upstreamExecutionIds = new Map();
const cargoLock = readFileSync(resolve(root, "Cargo.lock"), "utf8");
const cargoPackage = (packageName) => {
  const escapedName = packageName.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");
  const pattern = new RegExp(
    `\\[\\[package\\]\\]\\nname = "${escapedName}"\\nversion = "([^"]+)"\\nsource = "([^"]+)"\\nchecksum = "([0-9a-f]{64})"`,
    "u",
  );
  return pattern.exec(cargoLock);
};
for (const source of upstream.sources) {
  const isExternalCrateEvidence =
    typeof source.path === "string" && source.path.startsWith("crates.io:");
  if (isExternalCrateEvidence) {
    const execution = source.execution;
    if (typeof execution !== "object" || execution === null || Array.isArray(execution)) {
      fail(`external source ${source.source} must define executable evidence`);
    }
    for (const field of [
      "id",
      "repository",
      "source_commit",
      "package",
      "version",
      "cargo_checksum",
      "crate_path",
    ]) {
      if (typeof execution[field] !== "string" || execution[field].length === 0) {
        fail(`external source ${source.source} execution.${field} is required`);
      }
    }
    if (!/^https:\/\/github[.]com\/reallyme\/[a-z0-9-]+$/u.test(execution.repository)) {
      fail(`external source ${source.source} repository is not an approved immutable source`);
    }
    if (!/^[0-9a-f]{40}$/u.test(execution.source_commit)) {
      fail(`external source ${source.source} source_commit must be an exact Git commit`);
    }
    if (!/^[0-9a-f]{64}$/u.test(execution.cargo_checksum)) {
      fail(`external source ${source.source} cargo_checksum is invalid`);
    }
    if (
      !Array.isArray(execution.test_binaries) ||
      execution.test_binaries.length === 0 ||
      execution.test_binaries.some(
        (name) => typeof name !== "string" || !/^[a-z0-9_-]+$/u.test(name),
      )
    ) {
      fail(`external source ${source.source} must list exact test binaries`);
    }
    if (
      !Array.isArray(execution.command) ||
      execution.command.length < 4 ||
      execution.command[0] !== "cargo" ||
      execution.command[1] !== "test" ||
      execution.command.some((argument) => typeof argument !== "string" || argument.length === 0)
    ) {
      fail(`external source ${source.source} must define an exact cargo test command`);
    }
    const locked = cargoPackage(execution.package);
    if (
      locked === null ||
      locked[1] !== execution.version ||
      !locked[2].startsWith("registry+") ||
      locked[3] !== execution.cargo_checksum
    ) {
      fail(`external source ${source.source} does not match Cargo.lock`);
    }
    const existing = upstreamExecutionIds.get(execution.id);
    if (existing !== undefined && !isDeepStrictEqual(existing, execution)) {
      fail(`external execution id ${execution.id} has conflicting definitions`);
    }
    upstreamExecutionIds.set(execution.id, execution);
  }
  if (source.test_names === undefined) {
    continue;
  }
  if (!Array.isArray(source.test_names)) {
    fail("conformance/upstream/tests.json test_names fields must be arrays");
  }
  for (const testName of source.test_names) {
    if (typeof testName !== "string" || testName.length === 0) {
      fail("conformance/upstream/tests.json contains an invalid external test name");
    }
    if (upstreamTestNames.has(testName)) {
      fail(`upstream test name ${testName} is ambiguous across evidence sources`);
    }
    upstreamTestNames.add(testName);
  }
}

const collectRustFiles = (relativeDir, files = []) => {
  const absoluteDir = resolve(root, relativeDir);
  if (!existsSync(absoluteDir)) {
    return files;
  }
  for (const entry of readdirSync(absoluteDir)) {
    if ([".git", "target", "node_modules"].includes(entry)) {
      continue;
    }
    const absolutePath = resolve(absoluteDir, entry);
    const stat = statSync(absolutePath);
    if (stat.isDirectory()) {
      collectRustFiles(`${relativeDir}/${entry}`, files);
    } else if (entry.endsWith(".rs")) {
      files.push(absolutePath);
    }
  }
  return files;
};

const findCargoManifests = (relativeDir, manifests = []) => {
  const absoluteDir = resolve(root, relativeDir);
  if (!existsSync(absoluteDir)) {
    return manifests;
  }
  for (const entry of readdirSync(absoluteDir)) {
    if ([".git", "target", "node_modules"].includes(entry)) {
      continue;
    }
    const relativeEntry = `${relativeDir}/${entry}`;
    const absoluteEntry = resolve(root, relativeEntry);
    const stat = statSync(absoluteEntry);
    if (stat.isDirectory()) {
      findCargoManifests(relativeEntry, manifests);
    } else if (entry === "Cargo.toml") {
      manifests.push(relativeEntry);
    }
  }
  return manifests;
};

const rustTestNames = new Set();
const rustTestSourceByName = new Map();
const rustIdentifiersByFile = new Map();
const attributedRustFunctionPattern = /((?:\s*#\[[^\]]+\]\s*)+)\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/gu;
const rustTestAttributePattern = /#\[(?:[A-Za-z_][A-Za-z0-9_]*::)?test(?:\([^\]]*\))?\]/u;
const rustIgnoreAttributePattern = /#\[(?:[A-Za-z_][A-Za-z0-9_]*::)?ignore(?:\([^\]]*\))?\]/u;
const rustIdentifierPattern = /\b(?:fn|struct|enum|trait|const|static|type)\s+([A-Za-z_][A-Za-z0-9_]*)\b/g;
for (const file of [
  ...collectRustFiles("crates"),
  ...collectRustFiles("tests"),
]) {
  const source = readFileSync(file, "utf8");
  const fileIdentifiers = new Set();
  let identifierMatch = rustIdentifierPattern.exec(source);
  while (identifierMatch !== null) {
    fileIdentifiers.add(identifierMatch[1]);
    identifierMatch = rustIdentifierPattern.exec(source);
  }
  let match = attributedRustFunctionPattern.exec(source);
  while (match !== null) {
    const attributes = match[1];
    const functionName = match[2];
    if (
      attributes !== undefined &&
      functionName !== undefined &&
      rustTestAttributePattern.test(attributes) &&
      !rustIgnoreAttributePattern.test(attributes)
    ) {
      rustTestNames.add(functionName);
      const sourcePath = relative(root, file).replaceAll("\\", "/");
      const sources = rustTestSourceByName.get(functionName) ?? [];
      sources.push(sourcePath);
      rustTestSourceByName.set(functionName, sources);
    }
    match = attributedRustFunctionPattern.exec(source);
  }
  rustIdentifiersByFile.set(relative(root, file).replaceAll("\\", "/"), fileIdentifiers);
}

const crateIdentifiers = new Map();
const crateRootByName = new Map();
const localCrateRoots = new Set();
for (const manifest of findCargoManifests("crates")) {
  const manifestSource = readFileSync(resolve(root, manifest), "utf8");
  const packageName = /^name\s*=\s*"([^"]+)"$/mu.exec(manifestSource)?.[1];
  if (packageName === undefined) {
    continue;
  }
  const crateName = packageName.replaceAll("-", "_");
  const identifiers = new Set();
  const crateRoot = dirname(manifest);
  for (const sourceFile of collectRustFiles(`${crateRoot}/src`)) {
    const sourcePath = relative(root, sourceFile).replaceAll("\\", "/");
    for (const identifier of rustIdentifiersByFile.get(sourcePath) ?? []) {
      identifiers.add(identifier);
    }
  }
  crateIdentifiers.set(crateName, identifiers);
  crateRootByName.set(crateName, crateRoot);
  localCrateRoots.add(crateRoot);
}

const crateRootForSource = (sourcePath) =>
  [...localCrateRoots]
    .filter((crateRoot) => sourcePath === crateRoot || sourcePath.startsWith(`${crateRoot}/`))
    .sort((left, right) => right.length - left.length)[0];

// These tests deliberately exercise an implementation through a separately
// published adapter or policy crate. Every other local test must live in a
// crate named by the requirement's implementation evidence, preventing an
// unrelated test elsewhere in the workspace from satisfying the gate.
const approvedCrossCrateEvidence = new Set([
  "CLAIMS-MUST-011:predefined_policy_profiles_validate_representative_registry_claims",
  "DID-MUST-002:controller_array_roundtrip",
  "DID-MUST-003:proto_roundtrip_preserves_did_document",
  "DID-METHOD-MUST-001:did_method_valid_vectors_are_accepted",
  "DID-METHOD-MUST-001:did_method_invalid_vectors_fail_closed",
  "DI-MUST-001:verify_proof_succeeds_for_created_document",
  "DI-MUST-001:verify_proof_fails_if_current_core_changes",
  "PROFILE-MUST-005:eu_pid_rejects_wrong_profile_family",
  "RESOURCE-MUST-011:trusted_list_anchors_reject_empty_and_accept_the_maximum_count",
  "RESOURCE-MUST-011:trusted_list_anchors_reject_more_than_the_core_root_limit",
  "RESOURCE-MUST-011:trusted_list_anchors_reject_oversized_der",
  "RESOURCE-MUST-011:trusted_list_anchors_reject_aggregate_pem_budget_exhaustion",
  "RESOURCE-MUST-011:lower_native_entry_rejects_excessive_roots_before_xml_processing",
  "REVOCATION-MUST-002:verifies_clear_revocation_status",
  "VP-MUST-001:sd_jwt_presentation_round_trips_through_proto_bytes",
  "VP-MUST-001:invalid_hash_length_is_rejected",
  "VP-MUST-002:unspecified_disclosure_mode_is_rejected",
]);

const vectorManifest = readJson("vectors/manifest.json");
const vectorSuiteIds = new Set();
if (!Array.isArray(vectorManifest.suites)) {
  fail("vectors/manifest.json must list vector suites");
}
for (const suite of vectorManifest.suites) {
  if (typeof suite.id !== "string" || suite.id.length === 0) {
    fail("vectors/manifest.json contains a suite without an id");
  }
  vectorSuiteIds.add(suite.id);
}

const conceptInventory = readJson("conformance/concepts.json");
if (conceptInventory.schema !== "reallyme.identity.conformance.concepts.v1") {
  fail("conformance/concepts.json has an unexpected schema");
}
if (!Array.isArray(conceptInventory.concepts) || conceptInventory.concepts.length === 0) {
  fail("conformance/concepts.json must list identity concepts");
}

const allowedMappingStatuses = new Set([
  "section_by_section",
  "representative",
  "in_progress",
  "external_upstream",
  "not_applicable",
]);
const allowedPublishingRoles = new Set([
  "core_facade_candidate",
  "core_support_candidate",
  "core_support_published",
  "external_dependency",
  "sdk_public",
  "unpublished_internal",
  "not_applicable",
]);
const requirementFiles = new Set(
  readdirSync(requirementsDir)
    .filter((entry) => entry.endsWith(".json"))
    .map((entry) => `conformance/requirements/${entry}`),
);
const coveredManifests = new Map();
const conceptIds = new Set();
for (const concept of conceptInventory.concepts) {
  if (typeof concept.id !== "string" || concept.id.length === 0) {
    fail("conformance/concepts.json contains a concept without an id");
  }
  if (conceptIds.has(concept.id)) {
    fail(`concept ${concept.id} appears more than once`);
  }
  conceptIds.add(concept.id);

  for (const field of ["title", "owner"]) {
    if (typeof concept[field] !== "string" || concept[field].length === 0) {
      fail(`conformance/concepts.json:${concept.id} field ${field} is required`);
    }
  }

  for (const field of ["local_crates", "external_crates", "public_api", "conformance_files", "coverage_notes"]) {
    if (!Array.isArray(concept[field])) {
      fail(`conformance/concepts.json:${concept.id} field ${field} must be an array`);
    }
  }
  for (const note of concept.coverage_notes) {
    if (typeof note !== "string" || note.trim().length === 0) {
      fail(`conformance/concepts.json:${concept.id} coverage_notes must contain nonempty text`);
    }
  }
  if (concept.local_crates.length === 0 && concept.external_crates.length === 0) {
    fail(`conformance/concepts.json:${concept.id} must name a local or external crate`);
  }
  if (concept.public_api.length === 0) {
    fail(`conformance/concepts.json:${concept.id} must name a public API surface`);
  }
  if (!allowedMappingStatuses.has(concept.mapping_status)) {
    fail(`conformance/concepts.json:${concept.id} has unsupported mapping_status ${concept.mapping_status}`);
  }
  if (concept.mapping_status !== "section_by_section" && concept.coverage_notes.length === 0) {
    fail(`conformance/concepts.json:${concept.id} must describe its current coverage boundary in coverage_notes`);
  }
  if (typeof concept.release_blocker !== "boolean") {
    fail(`conformance/concepts.json:${concept.id} field release_blocker must be boolean`);
  }
  if (typeof concept.publishing !== "object" || concept.publishing === null) {
    fail(`conformance/concepts.json:${concept.id} field publishing is required`);
  }
  if (!allowedPublishingRoles.has(concept.publishing.role)) {
    fail(`conformance/concepts.json:${concept.id} has unsupported publishing role ${concept.publishing.role}`);
  }
  if (typeof concept.publishing.package !== "string" || concept.publishing.package.length === 0) {
    fail(`conformance/concepts.json:${concept.id} publishing.package is required`);
  }
  if (typeof concept.publishing.publish_ready !== "boolean") {
    fail(`conformance/concepts.json:${concept.id} publishing.publish_ready must be boolean`);
  }
  if (typeof concept.publishing.notes !== "string" || concept.publishing.notes.length === 0) {
    fail(`conformance/concepts.json:${concept.id} publishing.notes is required`);
  }
  if (!concept.publishing.publish_ready && concept.coverage_notes.length === 0) {
    fail(`conformance/concepts.json:${concept.id} must describe publication gaps in coverage_notes when publish_ready is false`);
  }

  for (const localCrate of concept.local_crates) {
    if (typeof localCrate !== "string" || localCrate.length === 0) {
      fail(`conformance/concepts.json:${concept.id} contains an invalid local_crates entry`);
    }
    if (!existsSync(resolve(root, localCrate))) {
      fail(`conformance/concepts.json:${concept.id} local crate ${localCrate} does not exist`);
    }
    coveredManifests.set(localCrate, concept.id);
  }
  for (const externalCrate of concept.external_crates) {
    if (typeof externalCrate !== "string" || externalCrate.length === 0) {
      fail(`conformance/concepts.json:${concept.id} contains an invalid external_crates entry`);
    }
  }
  for (const conformanceFile of concept.conformance_files) {
    if (!requirementFiles.has(conformanceFile)) {
      fail(`conformance/concepts.json:${concept.id} references unknown conformance file ${conformanceFile}`);
    }
  }
}

for (const manifest of findCargoManifests("crates")) {
  if (!coveredManifests.has(manifest)) {
    fail(`${manifest} is not assigned to a concept in conformance/concepts.json`);
  }
}

const assertKnownTest = (relativePath, record, testName) => {
  if (!rustTestNames.has(testName) && !vectorSuiteIds.has(testName) && !upstreamTestNames.has(testName)) {
    fail(`${relativePath}:${record.id} references unknown test or vector suite ${testName}`);
  }
  const localSources = rustTestSourceByName.get(testName) ?? [];
  if (localSources.length > 1) {
    fail(`${relativePath}:${record.id} references ambiguous local test ${testName}`);
  }
};

const localImplementationCrateRoots = (implementation) => {
  const roots = new Set();
  for (const implementationPath of implementation) {
    if (implementationPath.startsWith("crates/")) {
      const sourcePath = implementationPath.split("#", 1)[0].replace(/:[0-9]+$/u, "");
      const crateRoot = crateRootForSource(sourcePath);
      if (crateRoot !== undefined) {
        roots.add(crateRoot);
      }
      continue;
    }
    const crateName = implementationPath.split("::", 1)[0];
    const crateRoot = crateRootByName.get(crateName);
    if (crateRoot !== undefined) {
      roots.add(crateRoot);
    }
  }
  return roots;
};

const ids = new Set();
for (const file of readdirSync(requirementsDir).filter((entry) => entry.endsWith(".json"))) {
  const relativePath = `conformance/requirements/${file}`;
  const records = readJson(relativePath);
  if (!Array.isArray(records) || records.length === 0) {
    fail(`${relativePath} must contain requirement records`);
  }

  for (const record of records) {
    if (typeof record.id !== "string" || record.id.length === 0) {
      fail(`${relativePath} contains a requirement without an id`);
    }
    if (ids.has(record.id)) {
      fail(`${record.id} appears more than once`);
    }
    ids.add(record.id);

    for (const field of ["source", "section", "keyword", "feature"]) {
      if (typeof record[field] !== "string" || record[field].length === 0) {
        fail(`${relativePath}:${record.id} field ${field} is required`);
      }
    }
    if (!sourceIds.has(record.source)) {
      fail(`${relativePath}:${record.id} source ${record.source} is not pinned in conformance/upstream/sources.lock`);
    }
    if (typeof record.applicable !== "boolean") {
      fail(`${relativePath}:${record.id} field applicable must be boolean`);
    }

    const implementation = requireArray(record, "implementation", relativePath);
    const positiveTests = requireArray(record, "positive_tests", relativePath);
    const negativeTests = requireArray(record, "negative_tests", relativePath);
    const positiveSet = new Set(positiveTests);
    const overlappingTest = negativeTests.find((testName) => positiveSet.has(testName));
    if (overlappingTest !== undefined) {
      fail(`${relativePath}:${record.id} uses ${overlappingTest} as both positive and negative evidence`);
    }
    for (const testName of [...positiveTests, ...negativeTests]) {
      assertKnownTest(relativePath, record, testName);
      const testSource = rustTestSourceByName.get(testName)?.[0];
      if (testSource !== undefined) {
        const testCrateRoot = crateRootForSource(testSource);
        const implementationRoots = localImplementationCrateRoots(implementation);
        const crossCrateKey = `${record.id}:${testName}`;
        if (
          testCrateRoot !== undefined &&
          implementationRoots.size > 0 &&
          !implementationRoots.has(testCrateRoot) &&
          !approvedCrossCrateEvidence.has(crossCrateKey)
        ) {
          fail(
            `${relativePath}:${record.id} uses unrelated test ${testName} from ${testCrateRoot}`,
          );
        }
      }
    }
    for (const implementationPath of implementation) {
      if (typeof implementationPath !== "string" || implementationPath.length === 0) {
        fail(`${relativePath}:${record.id} contains an invalid implementation path`);
      }
      if (implementationPath.includes("/")) {
        const [pathWithLine, symbol] = implementationPath.split("#", 2);
        const sourcePath = pathWithLine.replace(/:[0-9]+$/u, "");
        const isPinnedExternalPath = externalImplementationPrefixes.some((prefix) =>
          sourcePath.startsWith(prefix),
        );
        if (!isPinnedExternalPath && !existsSync(resolve(root, sourcePath))) {
          fail(`${relativePath}:${record.id} references missing implementation ${implementationPath}`);
        }
        if (!isPinnedExternalPath && symbol !== undefined) {
          if (!/^[A-Za-z_][A-Za-z0-9_]*$/u.test(symbol)) {
            fail(`${relativePath}:${record.id} has an invalid implementation symbol ${implementationPath}`);
          }
          const identifiers = rustIdentifiersByFile.get(sourcePath);
          if (identifiers === undefined || !identifiers.has(symbol)) {
            fail(`${relativePath}:${record.id} references missing implementation symbol ${implementationPath}`);
          }
        }
      } else {
        const symbolParts = implementationPath.split("::");
        const symbol = symbolParts.at(-1);
        const crateName = symbolParts[0];
        const isPinnedExternalSymbol = externalImplementationSymbolPrefixes.some((prefix) =>
          implementationPath.startsWith(prefix),
        );
        if (
          !isPinnedExternalSymbol &&
          (symbolParts.length < 2 ||
            symbol === undefined ||
            crateName === undefined ||
            !crateIdentifiers.get(crateName)?.has(symbol))
        ) {
          fail(`${relativePath}:${record.id} references unknown implementation symbol ${implementationPath}`);
        }
      }
    }

    if (record.applicable) {
      if (implementation.length === 0) {
        fail(`${relativePath}:${record.id} applicable requirement has no implementation`);
      }
      if (positiveTests.length === 0 || negativeTests.length === 0) {
        fail(`${relativePath}:${record.id} applicable requirement requires positive and negative tests`);
      }
      if (record.exclusion_reason !== null) {
        fail(`${relativePath}:${record.id} applicable requirement must not have an exclusion reason`);
      }
    } else if (typeof record.exclusion_reason !== "string" || record.exclusion_reason.length === 0) {
      fail(`${relativePath}:${record.id} inapplicable requirement must explain the exclusion`);
    }
  }
}

console.log(
  `conformance coverage checks passed for ${ids.size} requirements across ${conceptIds.size} concepts`,
);
