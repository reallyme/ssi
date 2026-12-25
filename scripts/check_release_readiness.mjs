#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { upstreamCheckoutPinFailures } from "./check_upstream_checkout_pins.mjs";
import { wasmBindgenCliPinFailures } from "./check_wasm_bindgen_cli_pin.mjs";
import { hasGuardedSpkiOwnership } from "./check_guarded_spki_ownership.mjs";
import { repositorySourcePaths } from "./privacy/repository_files.mjs";

const releaseReadinessCoreUrl = process.env.RELEASE_READINESS_CORE_URL;
if (typeof releaseReadinessCoreUrl !== "string" || releaseReadinessCoreUrl.length === 0) {
  console.error("release readiness check failed: pinned runner did not supply its policy core");
  process.exit(1);
}

let releaseReadinessCore;
try {
  const parsedCoreUrl = new URL(releaseReadinessCoreUrl);
  if (parsedCoreUrl.protocol !== "file:") {
    console.error("release readiness check failed: pinned runner policy core is invalid");
    process.exit(1);
  }
  releaseReadinessCore = await import(parsedCoreUrl.href);
} catch {
  console.error("release readiness check failed: pinned runner policy core is invalid");
  process.exit(1);
}

const { createReleaseReadinessContext, scrubCommentsForAssertion } = releaseReadinessCore;
if (
  typeof createReleaseReadinessContext !== "function" ||
  typeof scrubCommentsForAssertion !== "function"
) {
  console.error("release readiness check failed: pinned runner policy core is incomplete");
  process.exit(1);
}

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const shared = createReleaseReadinessContext({
  scriptUrl: import.meta.url,
  requireTrackedFiles: true,
});

function assertNoDocumentationSpdxHeaders() {
  const tracked = spawnSync(
    "git",
    ["ls-files", "-z", "--", "*.md", "*.txt"],
    { cwd: root, encoding: "utf8" },
  );
  if (tracked.status !== 0) {
    fail("unable to enumerate tracked documentation");
  }
  for (const path of tracked.stdout.split("\0").filter(Boolean)) {
    const source = readText(path);
    if (
      source.includes("SPDX-FileCopyrightText:") ||
      source.includes("SPDX-License-Identifier:")
    ) {
      fail(`${path} must not carry an SPDX header`);
    }
  }
}

shared.assertReallyMeReleasePackagePolicy({
  scriptPath: "scripts/check_release_readiness.mjs",
  // The shared validation package has its own version, independent of SSI.
  version: "0.10.0",
});
{
  const sources = repositorySourcePaths(root);
  shared.assertPanicSafetyPolicy({
    requireArithmeticLint: true,
    requireOverflowChecks: true,
    forbidUncheckedIndexing: true,
    requireFfiPanicGuards: true,
    forbidUnboundedAllocations: true,
    trustBoundaryFiles: sources.filter((path) =>
      path.startsWith("crates/") && path.includes("/src/") && path.endsWith(".rs")),
    fuzzTargets: sources.filter((path) =>
      path.startsWith("fuzz/fuzz_targets/") && path.endsWith(".rs")).map((path) => ({ path })),
  });
}
const releaseReadinessConfig = JSON.parse(shared.readText(".github/release-readiness.json"));
shared.assertWorkflowActionsPinned({
  allowLocalActions: false,
  allowedNonShaUses: Object.values(releaseReadinessConfig.lanes)
    .map(({ workflow }) => `./.github/workflows/${workflow}`),
});
shared.assertWorkflowPolicy({
  path: ".github/workflows/rust-ci.yml",
  jobs: {
    "rust-checks": { needs: [] },
    "dependency-review": { needs: [] },
    "workspace-tests": { needs: [] },
    "release-tests": { needs: [] },
    "package-archives": { needs: [] },
    rust: { needs: ["rust-checks", "dependency-review", "workspace-tests", "release-tests", "package-archives", "msrv", "fuzz-build", "security-mutations", "semver", "platform-boundaries"] },
  },
  runSteps: [
    {
      job: "rust-checks",
      name: "Build architecture syntax inspector",
      run: "cargo build --locked --manifest-path scripts/architecture/inspector/Cargo.toml",
      workingDirectory: "reallyme/ssi",
    },
    {
      job: "rust-checks",
      name: "Format",
      run: "cargo fmt --check",
      workingDirectory: "reallyme/ssi",
    },
    {
      job: "rust-checks",
      name: "Check conformance requirement coverage",
      run: "node scripts/check_conformance_coverage.mjs",
      workingDirectory: "reallyme/ssi",
    },
    {
      job: "rust-checks",
      name: "Check copied fixtures match canonical vectors",
      run: "node scripts/check_fixture_copies.mjs",
      workingDirectory: "reallyme/ssi",
    },
    {
      job: "rust-checks",
      name: "Check public API evolution policy",
      run: "node scripts/check_public_api_evolution.mjs",
      workingDirectory: "reallyme/ssi",
    },
    {
      job: "rust-checks",
      name: "Execute pinned upstream conformance evidence",
      run: 'node scripts/run_upstream_conformance_tests.mjs --source reallyme-jose=../jose --source reallyme-cose=../cose --output "${RUNNER_TEMP}/upstream-conformance.json"',
      workingDirectory: "reallyme/ssi",
    },
    {
      job: "rust-checks",
      name: "Generate conformance evidence from the clean CI commit",
      run: 'node scripts/generate_conformance_reports.mjs --output-dir "${RUNNER_TEMP}/ssi-conformance" --upstream-results "${RUNNER_TEMP}/upstream-conformance.json"',
      workingDirectory: "reallyme/ssi",
    },
    {
      job: "rust-checks",
      name: "Check all features with warnings denied",
      run: "cargo check --locked --workspace --all-features",
      workingDirectory: "reallyme/ssi",
    },
    {
      job: "rust-checks",
      name: "Clippy",
      run: "cargo clippy --locked --workspace --all-targets --all-features -- -D warnings",
      workingDirectory: "reallyme/ssi",
    },
    {
      job: "workspace-tests",
      name: "Test workspace feature lane",
      run: 'node scripts/run_bounded_nextest.mjs "${{ matrix.lane }}"',
      workingDirectory: "reallyme/ssi",
    },
    {
      job: "package-archives",
      name: "Inspect and test normalized crate archives",
      run: "node scripts/publish_crates_in_order.mjs inspect",
      workingDirectory: "reallyme/ssi",
    },
    {
      job: "rust",
      name: "Require all Rust validation jobs",
      run: 'test "$SOURCE_RESULT" = success\ntest "$DEPENDENCY_RESULT" = success\ntest "$TEST_RESULT" = success\ntest "$RELEASE_TEST_RESULT" = success\ntest "$PACKAGE_RESULT" = success\ntest "$MSRV_RESULT" = success\ntest "$FUZZ_RESULT" = success\ntest "$MUTATION_RESULT" = success\ntest "$SEMVER_RESULT" = success\ntest "$PLATFORM_RESULT" = success',
    },
  ],
});
shared.assertWorkflowPolicy({
  path: ".github/workflows/crates-package-preflight.yml",
  jobs: {
    "verify-source-sha": { needs: [] },
    "crates-package": { needs: ["verify-source-sha"] },
    "attest-reviewed-evidence": { needs: ["verify-source-sha", "crates-package"] },
  },
  runSteps: [
    {
      job: "verify-source-sha",
      name: "Install cargo-outdated",
      run: "cargo install cargo-outdated --version '=0.20.0' --locked",
      workingDirectory: "reallyme/ssi",
    },
    {
      job: "crates-package",
      name: "Reject excluded tracked and historical paths",
      run: "python3 scripts/check_repository_privacy.py --history HEAD",
      workingDirectory: "reallyme/ssi",
    },
    {
      job: "crates-package",
      name: "Verify publication dependency order",
      run: "node scripts/publish_crates_in_order.mjs order",
      workingDirectory: "reallyme/ssi",
    },
    {
      job: "crates-package",
      name: "Inspect normalized crate tarballs and dry-run publication",
      run: "node scripts/publish_crates_in_order.mjs inspect",
      workingDirectory: "reallyme/ssi",
    },
    {
      job: "crates-package",
      name: "Generate clean SSI conformance evidence",
      run: 'node scripts/generate_conformance_reports.mjs --output-dir "${RUNNER_TEMP}/ssi-conformance" --upstream-results ../../upstream-conformance/upstream-conformance.json',
      workingDirectory: "reallyme/ssi",
    },
  ],
});
shared.assertWorkflowPermissionsPolicy({
  path: ".github/workflows/crates-package-preflight.yml",
  workflow: { actions: "read", contents: "read" },
  jobs: {
    "attest-reviewed-evidence": {
      actions: "read",
      attestations: "write",
      contents: "read",
      "id-token": "write",
    },
  },
});
shared.assertWorkflowPolicy({
  path: ".github/workflows/crates-release.yml",
  jobs: {
    "verify-preflight": { needs: [] },
    publish: { needs: ["verify-preflight"] },
    finalize: { needs: ["verify-preflight", "publish"] },
  },
  runSteps: [
    {
      job: "publish",
      name: "Reject excluded tracked and historical paths",
      run: "python3 scripts/check_repository_privacy.py --history HEAD",
      workingDirectory: "reallyme/ssi",
    },
    {
      job: "verify-preflight",
      name: "Match release inputs to workflow head and crate versions",
      run: "node scripts/verify_release_source.mjs",
      workingDirectory: "reallyme/ssi",
    },
    {
      job: "publish",
      name: "Verify approved public package set and publication order",
      run: "node scripts/inspect_publishable_crates.mjs\nnode scripts/publish_crates_in_order.mjs order",
      workingDirectory: "reallyme/ssi",
    },
    {
      job: "publish",
      name: "Publish crates in reviewed dependency order",
      run: "publication_status=0\nnode scripts/publish_crates_in_order.mjs publish || publication_status=$?\nprintf 'exit_code=%s\\n' \"$publication_status\" >> \"$GITHUB_OUTPUT\"",
      workingDirectory: "reallyme/ssi",
    },
    {
      job: "publish",
      name: "Require successful crate publication",
      run: 'test "$PUBLICATION_EXIT_CODE" -eq 0',
    },
  ],
});
shared.assertWorkflowPolicy({
  path: ".github/workflows/secret-scan.yml",
  jobs: { "secret-scan": { needs: [] } },
  runSteps: [
    {
      job: "secret-scan",
      name: "Scan complete Git history",
      run: "scripts/run_gitleaks.sh",
    },
  ],
});
shared.assertWorkflowPolicy({
  path: ".github/workflows/release-readiness.yml",
  jobs: { verify: { needs: [] } },
  runSteps: [{
    job: "verify",
    name: "Reject excluded tracked and historical paths",
    run: "python3 scripts/check_repository_privacy.py --history HEAD\npython3 scripts/update_archive_exclusions.py --check",
  }],
});
shared.assertWorkflowPolicy({
  path: ".github/workflows/protobuf-ci.yml",
  jobs: { verify: { needs: [] } },
  runSteps: [{
    job: "verify",
    name: "Check protobuf redaction and cleanup coverage",
    run: "node scripts/check_proto_zeroize_coverage.mjs",
    workingDirectory: "reallyme/ssi",
  }],
});
shared.assertWorkflowPolicy({
  path: ".github/workflows/repository-privacy.yml",
  jobs: { "excluded-paths": { needs: [] } },
  runSteps: [
    {
      job: "excluded-paths",
      name: "Test source-inventory privacy boundaries",
      run: "node --test scripts/privacy/tests/repository_files.test.mjs",
    },
    {
      job: "excluded-paths",
      name: "Test privacy safeguards against invalid inputs",
      run: "python3 -m unittest discover -s scripts/privacy/tests -p 'test_*.py'",
    },
    {
      job: "excluded-paths",
      name: "Reject ignored tracked and historical paths",
      run: "python3 scripts/check_repository_privacy.py --history HEAD",
    },
    {
      job: "excluded-paths",
      name: "Verify source-archive exclusion policy",
      run: "python3 scripts/update_archive_exclusions.py --check",
    },
  ],
});
// The generated dispatcher names Node lockfiles in environment data. Check
// runnable steps so deployment policy only applies to jobs that use Node.
const nodeWorkflowTool = /\b(?:node|npm|npx|pnpm|yarn|corepack|bun)\b/u;
const nodeVersionPin = /^\s*node-version:\s*(?:26|'26'|"26")\s*(?:#.*)?$/mu;
for (const workflow of shared.listFiles(".github/workflows").filter((path) => /\.ya?ml$/u.test(path))) {
  const lines = readText(workflow).split(/\r?\n/u);
  const jobs = Map.groupBy(shared.extractWorkflowSteps(workflow, { includeUnnamed: true }), (step) => step.job);
  for (const [job, steps] of jobs) {
    if (!steps.some(({ run }) => nodeWorkflowTool.test(run ?? ""))) continue;
    const pinned = steps.some((step) => step.uses?.startsWith("actions/setup-node@") &&
      nodeVersionPin.test(lines.slice(step.index, step.end).join("\n")));
    if (!pinned) fail(`${workflow} job ${job} must install Node 26`);
  }
}
shared.assertCargoFuzzWorkflowPolicy({
  workflow: ".github/workflows/fuzz.yml",
  version: "0.13.2",
  minimumInstallations: 1,
  requiredInstallSteps: [{ job: "build", name: "Install cargo-fuzz" }],
});
shared.assertCargoFuzzWorkflowPolicy({
  workflow: ".github/workflows/rust-ci.yml",
  version: "0.13.2",
  minimumInstallations: 1,
  requiredInstallSteps: [{ job: "fuzz-build", name: "Install cargo-fuzz" }],
});
shared.assertFuzzLockfileWorkflow(".github/workflows/rust-ci.yml", "fuzz-build");
shared.assertFuzzLockfileWorkflow(".github/workflows/fuzz.yml", "build");
shared.assertCargoWorkspacePolicy();
const trackedContexts = spawnSync("git", ["ls-files", "-z", "--", "contexts/"], {
  cwd: root,
  encoding: "utf8",
});
if (trackedContexts.status !== 0) fail("unable to enumerate tracked JSON-LD contexts");
shared.assertRepositoryShapePolicy({
  archetype: "protocol-engine",
  requiredLanes: ["crates", "contracts", "conformance", "docs", "scripts", ".github"],
  optionalLanes: ["vectors", "fuzz"],
  // The public source archive excludes the private snapshots in this lane.
  exceptions: trackedContexts.stdout.length === 0 ? [] : [
    { path: "contexts", reason: "organization-specific" },
  ],
  crates: [
    { path: "crates/audit", role: "domain" },
    { path: "crates/claims", role: "domain" },
    { path: "crates/compression/brotli", role: "support" },
    { path: "crates/credential", role: "domain" },
    { path: "crates/credential/vc/api", role: "adapter" },
    { path: "crates/credential/vc/ietf-sd-jwt", role: "adapter" },
    { path: "crates/credential/vc/jwt", role: "adapter" },
    { path: "crates/delivery/contact/api", role: "adapter" },
    { path: "crates/delivery/contact/core", role: "domain" },
    { path: "crates/delivery/contact/validator", role: "adapter" },
    { path: "crates/delivery/core", role: "domain" },
    { path: "crates/delivery/siop/api", role: "adapter" },
    { path: "crates/delivery/siop/core", role: "domain" },
    { path: "crates/delivery/siop/verifier", role: "domain" },
    { path: "crates/delivery/web/core", role: "transport" },
    { path: "crates/delivery/web/validator", role: "adapter" },
    { path: "crates/did/core/api", role: "adapter" },
    { path: "crates/did/core/common", role: "support" },
    { path: "crates/did/core/engine", role: "domain" },
    { path: "crates/did/core/types", role: "domain" },
    { path: "crates/did/methods/cheqd", role: "provider" },
    { path: "crates/did/methods/conformance", role: "test-support" },
    { path: "crates/did/methods/ebsi", role: "provider" },
    { path: "crates/did/methods/ion", role: "provider" },
    { path: "crates/did/methods/jwk", role: "provider" },
    { path: "crates/did/methods/key", role: "provider" },
    { path: "crates/did/methods/me", role: "provider" },
    { path: "crates/did/methods/web", role: "provider" },
    { path: "crates/disclosure-policy", role: "domain" },
    { path: "crates/envelopes/data_integrity", role: "adapter" },
    { path: "crates/envelopes/jwt_vc", role: "adapter" },
    { path: "crates/envelopes/mdoc", role: "adapter" },
    { path: "crates/envelopes/profiles", role: "domain" },
    { path: "crates/envelopes/sd_jwt", role: "adapter" },
    { path: "crates/eudi/etsi-eaa-conformance", role: "domain" },
    { path: "crates/eudi/rp-registration", role: "domain" },
    { path: "crates/keys", role: "provider" },
    { path: "crates/oauth", role: "domain" },
    { path: "crates/presentation/api", role: "adapter" },
    { path: "crates/presentation/core", role: "domain" },
    { path: "crates/presentation/policy", role: "domain" },
    { path: "crates/presentation/sd-jwt", role: "adapter" },
    { path: "crates/presentation/validator", role: "domain" },
    { path: "crates/profiles", role: "domain" },
    { path: "crates/proto", role: "proto" },
    { path: "crates/proto-codec", role: "proto-codec" },
    { path: "crates/revocation", role: "domain" },
    { path: "crates/revocation/crl/openssl", role: "provider" },
    { path: "crates/revocation/ocsp/core", role: "domain" },
    { path: "crates/revocation/ocsp/dispatch", role: "runtime" },
    { path: "crates/revocation/ocsp/openssl", role: "provider" },
    { path: "crates/single-use", role: "domain" },
    { path: "crates/ssi", role: "adapter" },
    { path: "crates/status", role: "domain" },
    { path: "crates/trust/api", role: "adapter" },
    { path: "crates/trust/core", role: "domain" },
    { path: "crates/trust/facade", role: "facade" },
    { path: "crates/trust/jades", role: "domain" },
    { path: "crates/trust/openssl", role: "provider" },
    { path: "crates/trust/tsl-core", role: "domain" },
    { path: "crates/trust/tsl-openssl", role: "provider" },
    { path: "crates/trust/tsl-xmlsec-sys", role: "provider" },
    { path: "crates/trust/tsl-xmlsec", role: "provider" },
    { path: "crates/trust/wasm", role: "adapter" },
    { path: "crates/trust/x509", role: "domain" },
  ],
  subLanes: {},
  forbiddenPaths: [
    "conformance/vectors",
    "crates/proto-audit",
    "crates/proto-common",
    "crates/proto-credential",
    "crates/proto-did",
    "crates/proto-identity-core",
    "crates/proto-presentation",
    "crates/proto-status",
    "crates/proto-trust",
  ],
  requireReleaseReadiness: true,
});
const generatedRustPrefixes = [
  "scripts/architecture/inspector/src/generated",
  "crates/proto/src/generated/buffa",
  "crates/proto/src/generated/guarded_did",
  "crates/proto/src/generated/guarded_common",
  "crates/proto/src/generated/guarded_eudi",
  "crates/keys/src/generated",
];

// Rust is the only source lane owned by this repository. Platform SDK source is
// validated in the repository that owns each SDK.
// Shared generated and vendored files retain their owner's exact headers.
const standardPackageHeaders = new Map([
  [".github/dependabot.yml", "generated"],
  [".github/workflows/ci.yml", "generated"],
  [".github/workflows/cla.yaml", "vendored"],
]);

const requiredPackageIncludeEntries = [
  '"/src/**/*.rs"',
  '"/Cargo.toml"',
  '"/README.md"',
  '"/LICENSE-MIT"',
  '"/LICENSE-APACHE"',
];

const publicPackageManifests = [
  "crates/trust/jades/Cargo.toml",
  "crates/eudi/rp-registration/Cargo.toml",
  "crates/eudi/etsi-eaa-conformance/Cargo.toml",
  "crates/did/core/api/Cargo.toml",
  "crates/did/core/engine/Cargo.toml",
  "crates/did/methods/cheqd/Cargo.toml",
  "crates/did/methods/ebsi/Cargo.toml",
  "crates/did/methods/ion/Cargo.toml",
  "crates/did/methods/jwk/Cargo.toml",
  "crates/did/methods/key/Cargo.toml",
  "crates/did/methods/me/Cargo.toml",
  "crates/did/methods/web/Cargo.toml",
  "crates/envelopes/data_integrity/Cargo.toml",
  "crates/keys/Cargo.toml",
  "crates/presentation/api/Cargo.toml",
  "crates/presentation/policy/Cargo.toml",

  "crates/audit/Cargo.toml",
  "crates/claims/Cargo.toml",
  "crates/compression/brotli/Cargo.toml",
  "crates/credential/Cargo.toml",
  "crates/did/core/common/Cargo.toml",
  "crates/did/core/types/Cargo.toml",
  "crates/disclosure-policy/Cargo.toml",
  "crates/envelopes/mdoc/Cargo.toml",
  "crates/envelopes/sd_jwt/Cargo.toml",
  "crates/oauth/Cargo.toml",
  "crates/presentation/core/Cargo.toml",
  "crates/profiles/Cargo.toml",
  "crates/proto/Cargo.toml",
  "crates/proto-codec/Cargo.toml",
  "crates/revocation/Cargo.toml",
  "crates/status/Cargo.toml",
  "crates/single-use/Cargo.toml",
  "crates/trust/core/Cargo.toml",
  "crates/trust/facade/Cargo.toml",
  "crates/trust/x509/Cargo.toml",
];

const requiredInternalManifests = [
  "crates/envelopes/data_integrity/Cargo.toml",
  "crates/envelopes/jwt_vc/Cargo.toml",
  "crates/envelopes/mdoc/Cargo.toml",
  "crates/envelopes/profiles/Cargo.toml",
  "crates/envelopes/sd_jwt/Cargo.toml",
  "crates/did/core/common/Cargo.toml",
  "crates/ssi/Cargo.toml",
  "crates/keys/Cargo.toml",
  "crates/oauth/Cargo.toml",
  "crates/proto/Cargo.toml",
  "crates/proto-codec/Cargo.toml",
  "crates/trust/x509/Cargo.toml",
];

const forbiddenRetiredManifests = [
  "crates/envelopes/cose/Cargo.toml",
  "crates/envelopes/es256-jws-cid-2025/Cargo.toml",
  "crates/envelopes/ietf/Cargo.toml",
  "crates/envelopes/jws-es256/Cargo.toml",
  "crates/envelopes/jwt/Cargo.toml",
  "crates/envelopes/x509/Cargo.toml",
];

const approvedPublicPackages = new Set([
  "reallyme-trust-jades",
  "reallyme-eudi-rp-registration",
  "reallyme-data-integrity",
  "reallyme-vp-policy",
  "reallyme-did-api",
  "reallyme-did-core",
  "reallyme-did-method-cheqd",
  "reallyme-did-method-ebsi",
  "reallyme-did-method-ion",
  "reallyme-did-method-jwk",
  "reallyme-did-method-key",
  "reallyme-did-method-me",
  "reallyme-did-method-web",
  "reallyme-keys",
  "reallyme-vp-api",

  "reallyme-etsi-eaa-conformance",
  "reallyme-mdoc",
  "reallyme-sd-jwt",
  "reallyme-trust-core",
  "reallyme-trust",
  "reallyme-compression-brotli",
  "reallyme-cose",
  "reallyme-credential-audit",
  "reallyme-credential-claims",
  "reallyme-credential-status",
  "reallyme-single-use",
  "reallyme-disclosure-policy",
  "reallyme-credential",
  "reallyme-ssi-core",
  "reallyme-did-types",
  "reallyme-ssi-proto",
  "reallyme-vp-core",
  "reallyme-jose",
  "reallyme-openid-oauth",
  "reallyme-openid4vc-profiles",
  "reallyme-revocation",
  "reallyme-ssi-proto-codec",
  "reallyme-trust-x509",
]);

const requiredWorkspaceLints = [
  ["workspace.lints.rust", "unsafe_code"],
  ["workspace.lints.rust", "missing_docs"],
  ["workspace.lints.clippy", "arithmetic_side_effects"],
  ["workspace.lints.clippy", "dbg_macro"],
  ["workspace.lints.clippy", "expect_used"],
  ["workspace.lints.clippy", "indexing_slicing"],
  ["workspace.lints.clippy", "large_include_file"],
  ["workspace.lints.clippy", "panic"],
  ["workspace.lints.clippy", "print_stderr"],
  ["workspace.lints.clippy", "print_stdout"],
  ["workspace.lints.clippy", "todo"],
  ["workspace.lints.clippy", "unimplemented"],
  ["workspace.lints.clippy", "unreachable"],
  ["workspace.lints.clippy", "unwrap_used"],
  ["workspace.lints.clippy", "wildcard_imports"],
];

const requiredCiNeedles = [
  "cargo fmt --check",
  "cargo check --locked --workspace --all-features",
  "cargo clippy --locked --workspace --all-targets --all-features -- -D warnings",
  'node scripts/run_bounded_nextest.mjs "${{ matrix.lane }}"',
  'cargo check --locked -p "${package}" --no-default-features --features wasm --target wasm32-unknown-unknown',
  "select(.features.wasm != null)",
  "cargo doc --locked --workspace --no-deps --all-features",
  "node scripts/check_conformance_coverage.mjs",
  "cargo +1.100.1 deny --locked --workspace --all-features --config deny.toml check bans",
  "scripts/audit_committed_lockfiles.sh",
];

const requiredFuzzTargets = [
  "fuzz_claim_path",
  "fuzz_claim_set",
  "fuzz_mdoc_device_response",
  "fuzz_sd_jwt_processing",
  "fuzz_xml_signature_profile",
  "fuzz_jades_header",
  "fuzz_status_tokens",
  "fuzz_status_list",
  "fuzz_x509_trust_der",
];

const requiredBoundedNextestNeedles = [
  '"nextest",',
  '"list",',
  '"binaries-only",',
  '"run",',
  '"--locked",',
  '"--test-threads",',
  '"--no-tests",',
  "const MACOS_CONCURRENCY = 1;",
  "const MACOS_BINARIES_PER_BATCH = 16;",
  "const DEFAULT_CONCURRENCY = 4;",
  "const BINARIES_PER_BATCH =",
  "const TEST_THREADS =",
];

const forbiddenRustFeatureNames = [/^swift\s*=/m, /^kotlin\s*=/m];

const requiredCryptoFeatureBundles = [
  [
    "crates/envelopes/sd_jwt/Cargo.toml",
    [
      "native = [\"sd-jwt-crypto\", \"reallyme-crypto/native\", \"reallyme-jose/native\"]",
      "wasm = [\"sd-jwt-crypto\", \"reallyme-crypto/wasm\", \"reallyme-jose/wasm\"]",
      "sd-jwt-crypto = [",
      "\"reallyme-crypto/csprng\"",
      "\"reallyme-crypto/dispatch\"",
      "\"reallyme-crypto/ed25519\"",
      "\"reallyme-crypto/jwk\"",
      "\"reallyme-crypto/sha2\"",
    ],
  ],
  [
    "crates/envelopes/mdoc/Cargo.toml",
    [
      "native = [\"mdoc-crypto\", \"reallyme-cose/native\", \"reallyme-crypto/native\"]",
      "wasm = [\"mdoc-crypto\", \"reallyme-cose/wasm\", \"reallyme-crypto/wasm\"]",
      "mdoc-crypto = [",
      "\"reallyme-crypto/dispatch\"",
      "\"reallyme-crypto/ed25519\"",
      "\"reallyme-crypto/p256\"",
      "\"reallyme-crypto/p384\"",
      "\"reallyme-crypto/p521\"",
      "\"reallyme-crypto/secp256k1\"",
      "\"reallyme-crypto/sha2\"",
    ],
  ],
];

function fail(message) {
  console.error(`release readiness check failed: ${message}`);
  process.exit(1);
}

function readText(path) {
  return readFileSync(resolve(root, path), "utf8");
}

const headerPolicyExtensions = new Set([
  ".js",
  ".mjs",
  ".py",
  ".proto",
  ".rs",
  ".sh",
  ".toml",
  ".ts",
  ".yaml",
  ".yml",
]);

const byteExactUpstreamVectorPrefixes = [
  "vectors/ietf-sd-jwt/",
  "vectors/sd-jwt-rfc9901/",
  "crates/envelopes/sd_jwt/tests/vectors/ietf-sd-jwt/",
  "crates/envelopes/sd_jwt/tests/vectors/sd-jwt-rfc9901/",
];

// Source checks must never traverse ignored private storage. Privacy checks
// reject force-added excluded paths independently; header checks read only the
// public source inventory, including new files awaiting staging.
const findHeaderPolicyFiles = () => repositorySourcePaths(root).filter((path) => {
  const extensionIndex = path.lastIndexOf(".");
  const extension = extensionIndex === -1 ? "" : path.slice(extensionIndex);
  return headerPolicyExtensions.has(extension) &&
    !byteExactUpstreamVectorPrefixes.some((prefix) => path.startsWith(prefix)) &&
    !generatedRustPrefixes.some((prefix) => path.startsWith(`${prefix}/`));
});

const findCargoManifests = (relativeDir) => {
  const absoluteDir = resolve(root, relativeDir);
  if (!existsSync(absoluteDir)) {
    return [];
  }

  const manifests = [];
  for (const entry of readdirSync(absoluteDir)) {
    const relativeEntry = `${relativeDir}/${entry}`;
    const absoluteEntry = resolve(root, relativeEntry);
    if (statSync(absoluteEntry).isDirectory()) {
      manifests.push(...findCargoManifests(relativeEntry));
    } else if (entry === "Cargo.toml") {
      manifests.push(relativeEntry);
    }
  }

  return manifests;
};

const findRustSources = (relativeDir) => {
  const absoluteDir = resolve(root, relativeDir);
  if (!existsSync(absoluteDir)) {
    return [];
  }

  const sources = [];
  for (const entry of readdirSync(absoluteDir)) {
    const relativeEntry = `${relativeDir}/${entry}`;
    const absoluteEntry = resolve(root, relativeEntry);
    if (statSync(absoluteEntry).isDirectory()) {
      sources.push(...findRustSources(relativeEntry));
    } else if (entry.endsWith(".rs")) {
      sources.push(relativeEntry);
    }
  }
  return sources;
};

const assertMissingDocsSuppressionsScoped = () => {
  const allowedGeneratedSources = new Set(["crates/proto/src/generated.rs"]);
  const suppression = /\b(?:allow|expect)\s*\([^)]*\bmissing_docs\b/su;

  for (const path of findRustSources("crates")) {
    const isTest = path.includes("/tests/") || path.endsWith("_tests.rs");
    const isExample = path.includes("/examples/");
    const isGenerated =
      allowedGeneratedSources.has(path) || path.includes("/src/generated/");
    if (!isTest && !isExample && !isGenerated && suppression.test(readText(path))) {
      fail(`${path} suppresses missing_docs outside tests, examples, or generated code`);
    }
  }
};

assertMissingDocsSuppressionsScoped();

const focusedSourceContinuations = new Map([
  [
    "crates/proto-codec/src/lib.rs",
    findRustSources("crates/proto-codec/src"),
  ],
]);

const rustIncludePattern = /^include!\("([^"]+)"\);$/gm;

const readExpandedRustSource = (path, visited = new Set()) => {
  if (visited.has(path)) {
    fail(`Rust source include cycle contains ${path}`);
  }
  const nextVisited = new Set(visited);
  nextVisited.add(path);
  return readText(path).replace(rustIncludePattern, (_, includedPath) => {
    const resolvedPath = resolve(dirname(resolve(root, path)), includedPath);
    const relativePath = resolvedPath.slice(root.length + 1).replaceAll("\\", "/");
    return readExpandedRustSource(relativePath, nextVisited);
  });
};

const readSearchableSource = (path) => {
  const source = path.endsWith(".rs") ? readExpandedRustSource(path) : readText(path);
  // Repository-specific assertions share the runner's lexer-aware comment
  // scrubbing. Inline or trailing comments must not preserve retired controls.
  return scrubCommentsForAssertion(path, source);
};

const assertContains = (path, needle) => {
  const sourcePaths = [path, ...(focusedSourceContinuations.get(path) ?? [])];
  if (!sourcePaths.some((sourcePath) => readSearchableSource(sourcePath).includes(needle))) {
    fail(`${sourcePaths.join(" or ")} does not contain ${needle}`);
  }
};

const assertDocumentationContains = (path, needle) => {
  if (!readText(path).includes(needle)) {
    fail(`${path} does not document ${needle}`);
  }
};

const stripTomlComment = (line) => {
  let quoted = false;
  let escaped = false;
  for (let index = 0; index < line.length; index += 1) {
    const character = line[index];
    if (escaped) {
      escaped = false;
    } else if (character === "\\" && quoted) {
      escaped = true;
    } else if (character === '"') {
      quoted = !quoted;
    } else if (character === "#" && !quoted) {
      return line.slice(0, index);
    }
  }
  return line;
};

const tomlStringValue = (source, expectedTable, expectedKey) => {
  let table = "";
  for (const rawLine of source.split(/\r?\n/u)) {
    const line = stripTomlComment(rawLine).trim();
    const tableMatch = /^\[([A-Za-z0-9_.-]+)\]$/u.exec(line);
    if (tableMatch !== null) {
      table = tableMatch[1];
      continue;
    }
    if (table !== expectedTable) {
      continue;
    }
    const assignment = /^([A-Za-z0-9_-]+)\s*=\s*"([^"]*)"$/u.exec(line);
    if (assignment?.[1] === expectedKey) {
      return assignment[2];
    }
  }
  return undefined;
};

const cargoManifestSource = readText("Cargo.toml");
for (const [table, key] of requiredWorkspaceLints) {
  if (tomlStringValue(cargoManifestSource, table, key) !== "deny") {
    fail(`Cargo.toml must set ${table}.${key} to deny`);
  }
}

const assertNotContains = (path, needle) => {
  const sourcePaths = [path, ...(focusedSourceContinuations.get(path) ?? [])];
  if (
    sourcePaths.some((sourcePath) =>
      (sourcePath.endsWith(".rs") ? readExpandedRustSource(sourcePath) : readText(sourcePath)).includes(
        needle,
      ),
    )
  ) {
    fail(`${sourcePaths.join(" or ")} unexpectedly contains ${needle}`);
  }
};

const assertExists = (path) => {
  if (!existsSync(resolve(root, path))) {
    fail(`${path} is missing`);
  }
};

const assertMissing = (path) => {
  if (existsSync(resolve(root, path))) {
    fail(`${path} is retired and must not be restored`);
  }
};

const parsePackageName = (manifestPath) => {
  const match = readText(manifestPath).match(/^name = "([^"]+)"$/m);
  if (!match) {
    fail(`${manifestPath} is missing a package name`);
  }
  return match[1];
};

const packageRoot = (manifestPath) => dirname(manifestPath);

assertContains("Cargo.toml", 'rust-version = "1.100"');
assertContains("Cargo.toml", 'panic = "abort"');
assertContains("Cargo.toml", 'license = "MIT OR Apache-2.0"');

assertContains("Cargo.toml", 'publish = false');
assertContains("Cargo.toml", 'repository = "https://github.com/reallyme/ssi"');
assertExists("LICENSE-MIT");
assertExists("LICENSE-APACHE");
assertMissing("LICENSE");
assertMissing("NOTICE");

const apacheOnlySources = new Set([
  "crates/credential/vc/ietf-sd-jwt/tests/demos.rs",
  "crates/credential/vc/ietf-sd-jwt/tests/utils/fixtures.rs",
  "crates/credential/vc/ietf-sd-jwt/tests/utils/mod.rs",
]);
const thirdPartyOnlySource =
  "crates/credential/vc/ietf-sd-jwt/tests/utils/mod.rs";
assertNoDocumentationSpdxHeaders();
for (const path of findHeaderPolicyFiles()) {
  const source = readText(path);
  const sourceLines = source.split("\n");
  const headerRegion = sourceLines.slice(0, 40).join("\n");
  const expectedCopyright =
    path === thirdPartyOnlySource
      ? "SPDX-FileCopyrightText: Copyright (c) 2024 DSR Corporation, Denver, Colorado."
      : standardPackageHeaders.has(path)
        ? "SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited"
        : "SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved";
  const expectedLicense = apacheOnlySources.has(path)
    ? "SPDX-License-Identifier: Apache-2.0"
    : "SPDX-License-Identifier: MIT OR Apache-2.0";

  if (!headerRegion.includes(expectedCopyright)) {
    fail(`${path} is missing the required SPDX copyright header`);
  }
  const expectedCopyrightLine = source.startsWith("<!--") || source.startsWith("#!") ? 1 : 0;
  if (!sourceLines[expectedCopyrightLine]?.includes(expectedCopyright)) {
    fail(`${path} must place its SPDX copyright at the canonical header position`);
  }
  if (!headerRegion.includes(expectedLicense)) {
    fail(`${path} is missing the required SPDX license expression`);
  }
}

assertContains("Cargo.toml", '"crates/ssi"');
assertExists("crates/proto/Cargo.toml");
assertMissing("crates/identity-core");
assertMissing("crates/vp");
assertMissing("crates/proto/identity-codec");
assertMissing("crates/did/core/proto");
assertMissing("crates/presentation/proto");
assertContains("Cargo.toml", '"crates/envelopes/data_integrity"');
assertContains("Cargo.toml", '"crates/envelopes/sd_jwt"');
assertContains("Cargo.toml", '"crates/trust/x509"');

for (const manifestPath of requiredInternalManifests) {
  assertExists(manifestPath);
}

for (const manifestPath of forbiddenRetiredManifests) {
  assertMissing(manifestPath);
}

for (const manifestPath of publicPackageManifests) {
  const manifest = readText(manifestPath);
  const name = parsePackageName(manifestPath);
  const rootPath = packageRoot(manifestPath);

  if (!name.startsWith("reallyme-")) {
    fail(`${manifestPath} package name must be namespaced with reallyme-`);
  }

  if (manifest.includes("publish = true") && !approvedPublicPackages.has(name)) {
    fail(`${name} is public but is not in the approved public package set`);
  }

  if (!manifest.includes("include = [")) {
    fail(`${manifestPath} must define an anchored package include allowlist`);
  }
  for (const expectedEntry of requiredPackageIncludeEntries) {
    if (!manifest.includes(expectedEntry)) {
      fail(`${manifestPath} package include allowlist omits ${expectedEntry}`);
    }
  }

  const sharesWorkspaceReadme = manifest.includes('readme = "../../README.md"');
  assertExists(sharesWorkspaceReadme ? "README.md" : `${rootPath}/README.md`);
  for (const license of ["LICENSE-MIT", "LICENSE-APACHE"]) {
    assertExists(`${rootPath}/${license}`);
  }
  for (const licenseFile of ["LICENSE-MIT", "LICENSE-APACHE"]) {
    if (readText(`${rootPath}/${licenseFile}`) !== readText(licenseFile)) {
      fail(`${rootPath}/${licenseFile} must match the repository license file exactly`);
    }
  }
}

for (const manifestPath of findCargoManifests("crates")) {
  const manifest = readText(manifestPath);
  const name = parsePackageName(manifestPath);

  if (
    !manifest.includes("license.workspace = true") &&
    !manifest.includes('license = "MIT OR Apache-2.0"')
  ) {
    fail(`${manifestPath} must use the repository dual-license expression`);
  }

  if (!manifest.includes("[lints]") || !manifest.includes("workspace = true")) {
    fail(`${manifestPath} must inherit workspace lints`);
  }

  if (manifest.includes("publish = true") && !approvedPublicPackages.has(name)) {
    fail(`${name} is public but is not in the approved public package set`);
  }

  for (const featureName of forbiddenRustFeatureNames) {
    if (featureName.test(manifest)) {
      fail(`${manifestPath} must not expose swift/kotlin Rust cargo features`);
    }
  }
}

for (const [manifestPath, needles] of requiredCryptoFeatureBundles) {
  for (const needle of needles) {
    assertContains(manifestPath, needle);
  }
}

const rootManifest = readText("Cargo.toml");
if (/^\[package\]$/mu.test(rootManifest)) {
  fail("Cargo.toml must remain a virtual workspace manifest");
}
for (const retiredRoot of ["src", "tests", "protos", "bindings", "gen", "packages", "examples"]) {
  assertMissing(retiredRoot);
}
assertExists("crates/ssi/src/lib.rs");
assertContains("crates/ssi/Cargo.toml", 'name = "reallyme-ssi"');
assertContains("crates/did/core/common/Cargo.toml", 'name = "reallyme-ssi-core"');
assertContains(
  "crates/did/core/common/tests/registry_tests.rs",
  "use reallyme_ssi_core::",
);

const ci = readText(".github/workflows/rust-ci.yml");
const activeCi = readSearchableSource(".github/workflows/rust-ci.yml");
for (const needle of requiredCiNeedles) {
  if (!ci.includes(needle)) {
    fail(`rust-ci.yml does not contain ${needle}`);
  }
}
const activeCiLines = activeCi.split("\n");
const workflowJobSource = (jobName) => {
  const start = activeCiLines.indexOf(`  ${jobName}:`);
  if (start === -1) {
    fail(`rust-ci.yml is missing ${jobName}`);
  }
  let end = start + 1;
  while (end < activeCiLines.length && !/^  [A-Za-z0-9_-]+:\s*$/u.test(activeCiLines[end])) {
    end += 1;
  }
  return activeCiLines.slice(start, end).join("\n");
};
const workspaceTestsJob = workflowJobSource("workspace-tests");
const workspaceTestLaneCount =
  workspaceTestsJob.match(/^ {8}lane: \[native, default\]\s*$/gmu)?.length ?? 0;
if (
  workspaceTestLaneCount !== 1 ||
  !workspaceTestsJob.includes("    strategy:\n      fail-fast: false")
) {
  fail("rust-ci.yml must run each bounded workspace test lane exactly once");
}
const rustGateJob = workflowJobSource("rust");
for (const needle of [
  "    name: fmt, lint, test, dependency policy",
  "    if: ${{ always() }}",
  "SOURCE_RESULT: ${{ needs.rust-checks.result }}",
  "DEPENDENCY_RESULT: ${{ needs.dependency-review.result }}",
  "TEST_RESULT: ${{ needs.workspace-tests.result }}",
  "RELEASE_TEST_RESULT: ${{ needs.release-tests.result }}",
  "PACKAGE_RESULT: ${{ needs.package-archives.result }}",
  "MSRV_RESULT: ${{ needs.msrv.result }}",
  "FUZZ_RESULT: ${{ needs.fuzz-build.result }}",
  "MUTATION_RESULT: ${{ needs.security-mutations.result }}",
  "SEMVER_RESULT: ${{ needs.semver.result }}",
  "PLATFORM_RESULT: ${{ needs.platform-boundaries.result }}",
]) {
  if (!rustGateJob.includes(needle)) {
    fail(`rust-ci.yml required Rust gate is missing ${needle}`);
  }
}
const allFeaturesCheckCount =
  ci.match(/cargo check --locked --workspace --all-features/gu)?.length ?? 0;
if (allFeaturesCheckCount !== 1) {
  fail("rust-ci.yml must run the all-features workspace check exactly once");
}

for (const workflow of [
  ".github/workflows/rust-ci.yml",
  ".github/workflows/crates-package-preflight.yml",
]) {
  assertContains(workflow, "path: reallyme/ssi");
  assertNotContains(workflow, "repository: reallyme/zk");
  assertContains(workflow, "working-directory: reallyme/ssi");
  if (readText(workflow).includes("repository: reallyme/crypto")) {
    fail(`${workflow} must use published ReallyMe Crypto crates, not a sibling checkout`);
  }
}
assertContains(".github/workflows/protobuf-ci.yml", "repository: me-id/didme");
assertContains(".github/workflows/protobuf-ci.yml", "path: me-id/didme");
assertContains(".github/workflows/protobuf-ci.yml", "sh scripts/test-didme-mandates.sh");
assertContains(
  ".github/workflows/rust-ci.yml",
  "sh scripts/install-xmlsec-linux.sh \"${RUNNER_TEMP}/xmlsec\"",
);
assertContains(
  ".github/workflows/rust-ci.yml",
  'echo "PKG_CONFIG_PATH=${RUNNER_TEMP}/xmlsec/lib/pkgconfig" >> "${GITHUB_ENV}"',
);
assertContains(
  ".github/workflows/rust-ci.yml",
  'echo "LD_LIBRARY_PATH=${RUNNER_TEMP}/xmlsec/lib" >> "${GITHUB_ENV}"',
);
assertContains("scripts/install-xmlsec-linux.sh", 'readonly XMLSEC_VERSION="1.3.13"');
assertContains("scripts/install-xmlsec-linux.sh", "--disable-crypto-dl");
assertContains(
  "scripts/install-xmlsec-linux.sh",
  'readonly XMLSEC_ARCHIVE_SHA256="7e500061eed734c55d74c786998e7562e55b1aaa72a2dff8ce3130b4c5b832d5"',
);
assertNotContains(".github/workflows/crates-package-preflight.yml", "repository: me-id/didme");
assertNotContains(".github/workflows/crates-package-preflight.yml", "Install XMLSec");
assertContains(".github/workflows/fuzz.yml", "path: reallyme/ssi");
assertNotContains(".github/workflows/fuzz.yml", "repository: reallyme/zk");
assertContains(".github/workflows/fuzz.yml", "working-directory: reallyme/ssi");
assertNotContains(".github/workflows/fuzz.yml", "  pull_request:");
assertNotContains(".github/workflows/fuzz.yml", "  push:");
assertContains(".github/workflows/fuzz.yml", "  schedule:");
assertContains(".github/workflows/fuzz.yml", "  workflow_dispatch:");

assertContains(
  ".github/workflows/protobuf-ci.yml",
  "cargo install reallyme-protoc-gen-buffa --version '=0.1.6' --locked",
);
assertContains(
  ".github/workflows/protobuf-ci.yml",
  "cargo install reallyme-protoc-gen-buffa-packaging --version '=0.1.6' --locked",
);
assertContains("Cargo.toml", 'buffa = { package = "reallyme-buffa", version = "^0.1.6"');
assertContains("Cargo.toml", 'buffa-types = { package = "reallyme-buffa-types", version = "^0.1.6"');
assertContains(".gitignore", "!crates/proto/src/generated/**");
assertContains("buf.gen.yaml", "clean: true");
assertContains("buf.gen.yaml", "strategy: all");
assertContains("buf.gen.yaml", "views=true");
assertContains("buf.gen.yaml", "json=true");
assertContains(
  "crates/proto/proto/identity/presentation/v1/presentation.proto",
  "debug_redact = true",
);
assertContains(
  "crates/proto/tests/presentation_generated_security_tests.rs",
  "sd_jwt_debug_is_redacted",
);
assertContains(
  "crates/proto-codec/src/presentation/own_presentation_proto.rs",
  "impl ZeroizeOnDrop for SensitivePresentationProto",
);
assertContains(
  "crates/presentation/core/src/protect_model.rs",
  "impl_zeroize_on_drop!(",
);
assertMissing("crates/proto-codec/vectors");
assertMissing("protos");

const rustSourcePaths = findRustSources("crates");
const includedRustSourcePaths = new Set();
for (const sourcePath of rustSourcePaths) {
  for (const match of readText(sourcePath).matchAll(rustIncludePattern)) {
    const resolvedPath = resolve(dirname(resolve(root, sourcePath)), match[1]);
    includedRustSourcePaths.add(resolvedPath.slice(root.length + 1).replaceAll("\\", "/"));
  }
}
for (const sourcePath of rustSourcePaths) {
  if (includedRustSourcePaths.has(sourcePath)) {
    continue;
  }
  const source = readExpandedRustSource(sourcePath);
  const manualMarkers = source.matchAll(
    /impl ZeroizeOnDrop for ([A-Za-z0-9_$]+) \{\}/g,
  );
  for (const marker of manualMarkers) {
    const typeName = marker[1];
    const fieldOwnedCleanup = hasGuardedSpkiOwnership(sourcePath, typeName, source);
    if (!source.includes(`impl Drop for ${typeName} {`) && !fieldOwnedCleanup) {
      fail(
        `${sourcePath} marks ${typeName} as ZeroizeOnDrop without a destructor that performs cleanup`,
      );
    }
  }
}
assertDocumentationContains(
  "crates/presentation/core/src/model.rs",
  "Presentation models deliberately do not implement Serde",
);
assertContains(
  "crates/presentation/api/src/commands.rs",
  "pub struct PresentationVerifyRequest",
);
assertContains(
  "crates/proto/proto/identity/credential/v1/subject_bundle.proto",
  "debug_redact = true",
);
assertContains(
  "crates/proto/proto/identity/audit/v1/audit.proto",
  "debug_redact = true",
);
assertContains("buf.gen.yaml", "exclude_package=.reallyme.crypto.v1");
assertContains("scripts/generate-protos.sh", "--include-imports");
assertExists(
  "crates/proto/src/generated/buffa/identity.did.v1.did.rs",
);
assertExists(
  "crates/proto/src/generated/buffa/meid.did.v1.did.rs",
);
assertMissing(
  "crates/proto/src/generated/buffa/reallyme.crypto.v1.crypto.rs",
);
assertContains(
  "crates/did/core/api/src/resolve.rs",
  "impl ZeroizeOnDrop for SensitiveDidResolutionResult",
);
assertContains(
  "crates/did/core/api/src/resolve.rs",
  "fn supports_capability",
);
assertContains(
  "crates/did/core/api/src/commands.rs",
  "impl ZeroizeOnDrop for SensitiveDidCreatedDocument",
);
assertContains(
  "crates/did/core/api/src/commands.rs",
  "impl ZeroizeOnDrop for SensitiveDidUpdatedDocument",
);
assertContains(
  "crates/did/core/api/src/commands.rs",
  "impl ZeroizeOnDrop for SensitiveDidDeactivatedDocument",
);
assertContains(
  "crates/did/core/api/src/commands.rs",
  "impl ZeroizeOnDrop for SensitiveDidRotatedDocument",
);
assertContains(
  "crates/did/core/api/src/commands.rs",
  "impl ZeroizeOnDrop for DidRotateRelationshipKeysDocumentRequest",
);
assertContains(
  "crates/did/core/api/src/commands.rs",
  "impl ZeroizeOnDrop for DidReplaceCompromisedKeysRequest",
);
assertContains(
  "crates/did/core/api/src/commands.rs",
  "impl ZeroizeOnDrop for DidRotateAllDocumentKeysRequest",
);
assertContains(
  "crates/did/core/api/src/commands.rs",
  "impl ZeroizeOnDrop for DidSetKeyRelationshipsDocumentRequest",
);
assertContains(
  "crates/did/core/api/src/messaging.rs",
  "impl ZeroizeOnDrop for MessagingPreKeySnapshot",
);
assertContains(
  "crates/did/core/api/src/commands.rs",
  "impl ZeroizeOnDrop for DidDesignateMessagingPreKeysRequest",
);
assertContains(
  "crates/did/core/api/src/commands.rs",
  "impl ZeroizeOnDrop for DidRotateMessagingPreKeysRequest",
);
assertContains(
  "crates/proto/src/zeroize_credential.rs",
  "pub fn zeroize_credential_envelope",
);
assertContains(
  "crates/presentation/api/src/commands.rs",
  "impl ZeroizeOnDrop for PresentationRequestCreateRequest",
);
assertMissing("crates/proto/src/zeroize_did.rs");
for (const [path, message] of [
  ["crates/proto/src/generated/buffa/meid.did.v1.did.rs", "DIDDocument"],
  ["crates/proto/src/generated/buffa/identity.did.v1.did.rs", "DidDocument"],
  ["crates/proto/src/generated/buffa/identity.did.me.v1.did_me.rs", "DidMeRecord"],
]) {
  assertContains(path, `impl ::buffa::sensitive::ZeroizeOnDrop for ${message}`);
  assertContains(path, `impl ::core::ops::Drop for ${message}`);
}
assertContains(
  "crates/proto-codec/src/did/sensitive_document.rs",
  "impl ZeroizeOnDrop for SensitiveDidDocument",
);
assertContains(
  "crates/did/core/engine/src/validate/did_document.rs",
  "impl Drop for FullValidationResult",
);
assertMissing("crates/dispatch");
assertMissing("crates/provider");
assertMissing("crates/proto/proto/reallyme/identity/v1");
assertMissing("crates/proto-codec/src/operation");
assertContains(
  "scripts/check-protos-fresh.sh",
  "generated protobuf bindings are ignored",
);

assertContains(
  ".github/workflows/crates-package-preflight.yml",
  "node .release-readiness/scripts/run-consumer-check.mjs",
);
assertExists("scripts/check-shared-dependency-boundaries.mjs");
assertContains(
  ".github/workflows/rust-ci.yml",
  "node scripts/check-shared-dependency-boundaries.mjs",
);
assertExists("scripts/run_bounded_nextest.mjs");
for (const needle of requiredBoundedNextestNeedles) {
  assertContains("scripts/run_bounded_nextest.mjs", needle);
}
const rustCiWorkflow = ".github/workflows/rust-ci.yml";
assertContains(rustCiWorkflow, "toolchain: 1.100.1");
assertContains(rustCiWorkflow, "cargo +nightly-2026-11-19 fuzz build");
assertContains(rustCiWorkflow, "cargo-mutants@27.1.0");
assertContains(rustCiWorkflow, "MUTATION_PACKAGE: ${{ matrix.package }}");
assertContains(rustCiWorkflow, "MUTATION_FILE: ${{ matrix.file }}");
assertContains(rustCiWorkflow, "MUTATION_EXAMINE: ${{ matrix.examine }}");
assertContains(rustCiWorkflow, '--examine-re "$MUTATION_EXAMINE"');
const protoCiWorkflow = ".github/workflows/protobuf-ci.yml";
shared.assertWorkflowRunStep(
  protoCiWorkflow,
  "Validate architecture syntax inspector",
  [
    "cargo fmt --manifest-path scripts/architecture/inspector/Cargo.toml --check",
    "cargo clippy --locked --manifest-path scripts/architecture/inspector/Cargo.toml --all-targets --all-features -- -D warnings",
    "cargo test --locked --manifest-path scripts/architecture/inspector/Cargo.toml",
    "cargo build --locked --manifest-path scripts/architecture/inspector/Cargo.toml",
  ].join("\n"),
  "verify",
  "reallyme/ssi",
);
for (const check of [
  "scripts/lint-protos.sh",
  "scripts/check-proto-contract.sh",
  "scripts/check-proto-first-boundaries.mjs",
  "scripts/check_proto_zeroize_coverage.mjs",
  "scripts/check-protos-fresh.sh",
  "scripts/check-protos-breaking.sh",
]) {
  assertContains(protoCiWorkflow, check);
}
assertContains(rustCiWorkflow, "identity-revocation-crl-openssl");
assertContains(rustCiWorkflow, "identity-revocation-ocsp-openssl");
assertContains(rustCiWorkflow, "identity-trust-openssl");
assertContains(rustCiWorkflow, "identity-trust-tsl-openssl");
assertContains(rustCiWorkflow, "CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER");
assertContains(rustCiWorkflow, "wasm-bindgen-test-runner");
for (const failure of wasmBindgenCliPinFailures(
  readText("Cargo.lock"),
  readText(rustCiWorkflow),
)) {
  fail(failure);
}
assertContains(
  rustCiWorkflow,
  "cargo check --locked -p reallyme-ssi -p identity-credential-trust-api",
);
assertExists("scripts/check-protos-breaking.sh");
assertContains("scripts/check-protos-breaking.sh", '"WIRE_JSON"');
assertExists(".github/workflows/repository-security.yml");
assertContains(".github/workflows/repository-security.yml", "schedule:");
shared.assertWorkflowPolicy({
  path: ".github/workflows/repository-security.yml",
  jobs: { "private-vulnerability-reporting": { needs: [] } },
  runSteps: [
    {
      job: "private-vulnerability-reporting",
      name: "Verify private vulnerability reporting",
      run: 'test "$(gh api "repos/${GITHUB_REPOSITORY}/private-vulnerability-reporting" --jq \'.enabled\')" = true',
    },
  ],
});
for (const workflow of [
  ".github/workflows/release-readiness.yml",
  ".github/workflows/rust-ci.yml",
  ".github/workflows/crates-package-preflight.yml",
  ".github/workflows/crates-release.yml",
]) {
  assertContains(workflow, "repository: reallyme/release-readiness");
  assertContains(workflow, "ref: 18a896ab0af18cb08aaa55748a8a7657881c4f09");
}
assertExists(".github/workflows/crates-package-preflight.yml");
assertExists(".github/workflows/crates-release.yml");
assertExists(".github/workflows/secret-scan.yml");
assertExists(".gitleaksignore");
assertExists("scripts/run_gitleaks.sh");
const releaseWorkflow = ".github/workflows/crates-release.yml";
const packagePreflightWorkflow = ".github/workflows/crates-package-preflight.yml";
const secretScanWorkflow = ".github/workflows/secret-scan.yml";
const releaseVersionMatch = readText("crates/proto/Cargo.toml").match(
  /^version = "([^"]+)"$/m,
);
if (releaseVersionMatch?.[1] === undefined) {
  fail("crates/proto/Cargo.toml has no unambiguous package version");
}
const releaseVersion = releaseVersionMatch[1];

// Package preflight and publication share a fail-closed authorization contract:
// explicit dispatch, source attestation, registry-secret authentication, and a
// separate publication step.
assertContains(packagePreflightWorkflow, "name: Crates Package Preflight");
assertContains(
  packagePreflightWorkflow,
  "run-name: Preflight crates ${{ inputs.version }} ${{ inputs.source_sha }}",
);
assertContains(packagePreflightWorkflow, "workflow_dispatch:");
assertContains(packagePreflightWorkflow, "version:");
assertContains(packagePreflightWorkflow, `default: ${releaseVersion}`);
assertContains(
  packagePreflightWorkflow,
  "group: crates-package-preflight-${{ inputs.version }}-${{ github.sha }}",
);
assertContains(packagePreflightWorkflow, "verify-source-sha:");
assertContains(packagePreflightWorkflow, "crates-package:");
assertContains(packagePreflightWorkflow, "runs-on: ubuntu-24.04");
assertNotContains(packagePreflightWorkflow, "runs-on: ubuntu-latest");
assertContains(packagePreflightWorkflow, "ref: ${{ github.sha }}");
assertContains(packagePreflightWorkflow, "fetch-depth: 0");
assertContains(packagePreflightWorkflow, "persist-credentials: false");
assertContains(packagePreflightWorkflow, "node-version: '26'");
assertContains(packagePreflightWorkflow, "toolchain: 1.100.1");
assertContains(packagePreflightWorkflow, "node scripts/verify_release_source.mjs");
assertContains(packagePreflightWorkflow, "node scripts/write_release_attestation.mjs");
assertContains(packagePreflightWorkflow, "- name: Show release form inputs");
assertContains(
  packagePreflightWorkflow,
  "gh workflow run crates-release.yml --repo github.com/$GITHUB_REPOSITORY --ref main -f version=$RELEASE_VERSION -f source_sha=$SOURCE_SHA",
);
assertContains(packagePreflightWorkflow, "run: scripts/run_gitleaks.sh");
assertContains(packagePreflightWorkflow, "uses: actions/upload-artifact@");
assertContains(
  packagePreflightWorkflow,
  "reallyme-ssi-crates-preflight-${{ inputs.version }}-${{ github.sha }}",
);
for (const duplicatedCiCommand of [
  "cargo fmt --check",
  "scripts/lint-protos.sh",
  "scripts/check-proto-contract.sh",
  "scripts/check-protos-fresh.sh",
  "scripts/check-proto-first-boundaries.mjs",
  "scripts/check-shared-dependency-boundaries.mjs",
  "scripts/check_conformance_coverage.mjs",
  "cargo check --locked --workspace",
  "cargo clippy",
  "scripts/run_bounded_nextest.mjs",
  "cargo doc",
  "cargo +1.100.1 deny --locked --workspace --all-features --config deny.toml check bans",
  "node --test scripts/*.test.mjs",
  "cargo-fuzz",
  "protoc-gen-reallyme-buffa",
  "wasm-bindgen-cli",
  "wasm-pack",
]) {
  assertNotContains(packagePreflightWorkflow, duplicatedCiCommand);
}

assertContains(releaseWorkflow, "name: Crates.io Release");
assertContains(releaseWorkflow, "run-name: Crates.io release @ ${{ github.sha }}");
assertContains(releaseWorkflow, "workflow_dispatch:");
assertContains(releaseWorkflow, "group: crates-release-${{ github.sha }}");
assertContains(
  releaseWorkflow,
  "group: crates-release-${{ needs.verify-preflight.outputs.release_version }}-${{ needs.verify-preflight.outputs.release_sha }}",
);
assertContains(releaseWorkflow, "actions: read");
assertContains(releaseWorkflow, "runs-on: ubuntu-24.04");
assertNotContains(releaseWorkflow, "runs-on: ubuntu-latest");
assertContains(releaseWorkflow, "environment: crates-io");
assertContains(releaseWorkflow, "verify-preflight:");
assertContains(releaseWorkflow, "ref: ${{ github.sha }}");
assertContains(releaseWorkflow, "persist-credentials: false");
assertContains(releaseWorkflow, "node-version: '26'");
assertContains(releaseWorkflow, "toolchain: 1.100.1");
assertContains(releaseWorkflow, "RELEASE_SHA: ${{ inputs.source_sha }}");
assertContains(releaseWorkflow, "RELEASE_VERSION: ${{ inputs.version }}");
assertNotContains(releaseWorkflow, "RELEASE_SOURCE_DERIVE_VERSION");
assertContains(releaseWorkflow, "RELEASE_ATTESTATION_RESOLVE_ONLY: '1'");
assertContains(releaseWorkflow, "uses: actions/download-artifact@");
assertContains(
  releaseWorkflow,
  "reallyme-ssi-crates-preflight-${{ steps.verify-source.outputs.release_version }}-${{ steps.verify-source.outputs.release_sha }}",
);
assertContains(
  releaseWorkflow,
  "run-id: ${{ steps.resolve-attestation.outputs.preflight_run_id }}",
);
assertContains(
  releaseWorkflow,
  "CARGO_REGISTRY_TOKEN: ${{ secrets.CARGO_REGISTRY_TOKEN }}",
);
assertNotContains(releaseWorkflow, "id-token: write");
assertNotContains(releaseWorkflow, "rust-lang/crates-io-auth-action");
assertNotContains(releaseWorkflow, "steps.crates-io-auth.outputs.token");
assertNotContains(releaseWorkflow, "dry-run:");
assertNotContains(releaseWorkflow, "node scripts/publish_crates_in_order.mjs inspect");
assertNotContains(releaseWorkflow, "cargo nextest run");
assertContains(releaseWorkflow, 'tag="reallyme-ssi-v${RELEASE_VERSION}"');
assertContains(
  releaseWorkflow,
  `if resolved_commit="$(gh api "repos/$GITHUB_REPOSITORY/commits/$tag" --jq '.sha' 2>/dev/null)"; then`,
);
assertNotContains(releaseWorkflow, "git push");
assertContains(releaseWorkflow, 'gh api --method POST "repos/$GITHUB_REPOSITORY/git/refs"');
assertContains(releaseWorkflow, "gh release create");
assertContains(releaseWorkflow, 'node scripts/extract_release_notes.mjs "$RELEASE_VERSION"');
assertContains(releaseWorkflow, "gh release upload");
assertContains(releaseWorkflow, "--notes-file release-notes.md");
assertContains(releaseWorkflow, "RELEASE_TAG: ${{ steps.release-tag.outputs.tag }}");
assertNotContains(releaseWorkflow, "--generate-notes");
assertContains(
  packagePreflightWorkflow,
  "node scripts/publish_crates_in_order.mjs inspect",
);
assertContains(
  packagePreflightWorkflow,
  "node scripts/write_release_attestation.mjs",
);
assertContains(packagePreflightWorkflow, "attestations: write");
assertContains(packagePreflightWorkflow, "id-token: write");
assertContains(packagePreflightWorkflow, "attest-reviewed-evidence:");
assertContains(packagePreflightWorkflow, "reallyme-ssi-crate-archives-${{");
assertContains(packagePreflightWorkflow, "subject-path: reviewed-crates/*.crate");
assertContains(
  packagePreflightWorkflow,
  "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8",
);
assertContains(
  releaseWorkflow,
  "node scripts/verify_release_attestation.mjs",
);
assertContains(releaseWorkflow, "attestations: read");
assertContains(releaseWorkflow, "gh attestation verify release-attestation/crates-preflight.json");
assertContains(releaseWorkflow, "--source-digest \"$RELEASE_SHA\"");
assertContains(releaseWorkflow, "--source-ref refs/heads/main");
assertContains(releaseWorkflow, "--deny-self-hosted-runners");
assertContains(
  releaseWorkflow,
  '--signer-workflow "$GITHUB_REPOSITORY/.github/workflows/crates-package-preflight.yml"',
);
assertNotContains(
  releaseWorkflow,
  '"$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/.github/workflows/crates-package-preflight.yml"',
);
assertContains(releaseWorkflow, "reallyme-ssi-crate-archives-${{");
assertContains(releaseWorkflow, "REVIEWED_CRATE_ARCHIVES_DIRECTORY: reviewed-crates");
assertContains(releaseWorkflow, 'test "$archive_count" -eq 36');
assertContains(
  releaseWorkflow,
  "node scripts/publish_crates_in_order.mjs publish",
);
assertContains("scripts/publish_crates_in_order.mjs", "Publish order");
assertContains(
  "scripts/publish_crates_in_order.mjs",
  "workspace publish dependency cycle",
);
assertContains("scripts/publish_crates_in_order.mjs", "REQUIRED_PUBLISH_ORDER_EDGES");
assertContains("scripts/publish_crates_in_order.mjs", "checkPathDependencyVersions();");
assertContains("scripts/publish_crates_in_order.mjs", "checkRequiredPublishOrderEdges();");
assertContains("scripts/publish_crates_in_order.mjs", "checkReleaseVersion();");
assertContains("scripts/publish_crates_in_order.mjs", 'const MODE_ORDER = "order";');
assertContains("scripts/publish_crates_in_order.mjs", '"--offline"');
assertNotContains("scripts/publish_crates_in_order.mjs", '"--no-run"');
assertContains("scripts/publish_crates_in_order.mjs", "CARGO_TARGET_DIR");
assertContains("scripts/publish_crates_in_order.mjs", "isEarlierWorkspaceDependency");
assertContains(
  "scripts/publish_crates_in_order.mjs",
  "dry-run reached unpublished ordered workspace dependencies",
);
assertContains("scripts/publish_crates_in_order.mjs", "retryAfterMs");
assertContains(
  "scripts/publish_crates_in_order.mjs",
  "const reviewedChecksum = verifyLocalPackageMatchesReviewed(pkg);",
);
assertContains(
  "scripts/publish_crates_in_order.mjs",
  "verifyPublishedPackageMatches(pkg, reviewedChecksum)",
);
assertContains(
  "scripts/publish_crates_in_order.mjs",
  '["package", "-p", pkg.name, "--no-verify", "--locked"]',
);
assertContains(
  "scripts/publish_crates_in_order.mjs",
  "published bytes differ from reviewed preflight",
);
assertContains(
  "scripts/publish_crates_in_order.mjs",
  'const publishedChecksum = createHash("sha256")',
);
assertContains("scripts/verify_release_source.mjs", "main:refs/remotes/origin/main");
assertContains("scripts/verify_release_source.mjs", "manifest-version-mismatch");
assertContains("scripts/verify_release_attestation.mjs", 'value.conclusion !== "success"');
assertContains("scripts/verify_release_attestation.mjs", 'value.event !== "workflow_dispatch"');
assertContains("scripts/verify_release_attestation.mjs", "attestation-input-mismatch");
assertContains("scripts/verify_release_attestation.mjs", "value.run_attempt !== 1");
assertContains("scripts/verify_release_attestation.mjs", "selectLatestPreflightRun");
assertContains("scripts/verify_release_attestation.mjs", "latest-preflight-run-not-successful");
assertContains("scripts/verify_release_attestation.mjs", "preflight-version-mismatch");
assertContains("scripts/verify_release_attestation.mjs", "preflight-run-id-changed");
assertContains("scripts/verify_release_attestation.mjs", 'const RUST_CI_WORKFLOW = "ci.yml"');
assertContains("scripts/verify_release_attestation.mjs", "selectLatestRustCiRun");
assertContains("scripts/verify_release_attestation.mjs", "rust-ci-run-mismatch");
assertContains("scripts/write_release_attestation.mjs", "reallyme.ssi.crates_preflight.v3");
assertContains("scripts/write_release_attestation.mjs", "rust_ci_run_id");
assertContains("scripts/write_release_attestation.mjs", "conformance_manifest_sha256");
assertContains(packagePreflightWorkflow, "CONFORMANCE_MANIFEST_SHA256: ${{ steps.verify-conformance.outputs.manifest_sha256 }}");
assertContains(releaseWorkflow, 'export CONFORMANCE_MANIFEST_SHA256="$digest"');
assertContains(releaseWorkflow, "CONFORMANCE_MANIFEST_SHA256: ${{ needs.verify-preflight.outputs.manifest_sha256 }}");
assertContains(releaseWorkflow, 'test "$digest" = "$CONFORMANCE_MANIFEST_SHA256"');
assertContains(secretScanWorkflow, "workflow_dispatch:");
assertContains(secretScanWorkflow, "fetch-depth: 0");
assertContains(secretScanWorkflow, "persist-credentials: false");
assertContains(secretScanWorkflow, "run: scripts/run_gitleaks.sh");
const secretScanMarkdownIgnoreCount = readText(secretScanWorkflow).match(
  /- "\*\*\/\*\.md"/gu,
)?.length ?? 0;
if (secretScanMarkdownIgnoreCount !== 0) {
  fail("secret-scan.yml must scan Markdown and text-only changes on pull requests and pushes");
}
assertContains("scripts/run_gitleaks.sh", 'readonly GITLEAKS_VERSION="8.30.1"');
assertContains(
  "scripts/run_gitleaks.sh",
  'readonly archive_platform="darwin_arm64"',
);
assertContains("scripts/run_gitleaks.sh", 'readonly archive_platform="darwin_x64"');
assertContains("scripts/run_gitleaks.sh", 'readonly archive_platform="linux_arm64"');
assertContains("scripts/run_gitleaks.sh", 'readonly archive_platform="linux_x64"');
for (const checksum of [
  "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5",
  "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709",
  "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
  "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
]) {
  assertContains("scripts/run_gitleaks.sh", checksum);
}
assertContains("scripts/run_gitleaks.sh", "command -v sha256sum");
assertContains("scripts/run_gitleaks.sh", "command -v shasum");
assertContains("scripts/run_gitleaks.sh", "gitleaks archive digest mismatch");
assertContains("scripts/run_gitleaks.sh", 'git --redact --no-banner --verbose .');
assertMissing(".github/workflows/release-preflight.yml");
assertExists("scripts/inspect_publishable_crates.mjs");
assertContains("scripts/inspect_publishable_crates.mjs", "scripts/check_public_release_graph.mjs");
assertContains("scripts/inspect_publishable_crates.mjs", "reallyme-compression-brotli");
assertContains("scripts/inspect_publishable_crates.mjs", "reallyme-ssi-proto");
assertContains("scripts/inspect_publishable_crates.mjs", "reallyme-openid-oauth");
assertContains("scripts/inspect_publishable_crates.mjs", "reallyme-openid4vc-profiles");
assertContains("scripts/inspect_publishable_crates.mjs", "reallyme-disclosure-policy");
assertContains("scripts/inspect_publishable_crates.mjs", "reallyme-credential-status");
assertContains("scripts/inspect_publishable_crates.mjs", "reallyme-trust-x509");
assertContains("scripts/inspect_publishable_crates.mjs", "reallyme-mdoc");
assertContains("scripts/inspect_publishable_crates.mjs", "reallyme-sd-jwt");
assertExists(".github/workflows/fuzz.yml");
assertNotContains(".github/workflows/fuzz.yml", "cargo +nightly-2026-09-01 fuzz build");
for (const target of requiredFuzzTargets) {
  assertContains("fuzz/Cargo.toml", `name = "${target}"`);
  assertContains("fuzz/README.md", `\`${target}\``);
  assertContains(".github/workflows/fuzz.yml", target);
  assertContains("scripts/generate_conformance_reports.mjs", `id: "${target}"`);
}
assertContains(".github/workflows/rust-ci.yml", "node scripts/check_conformance_coverage.mjs");
assertContains(".github/workflows/rust-ci.yml", "node scripts/check_public_release_graph.mjs");
assertContains(".github/workflows/rust-ci.yml", "node scripts/generate_conformance_reports.mjs");
assertContains(".github/workflows/rust-ci.yml", "--upstream-results");
assertContains(".github/workflows/rust-ci.yml", "node scripts/run_upstream_conformance_tests.mjs");
let upstreamManifest;
try {
  upstreamManifest = JSON.parse(readText("conformance/upstream/tests.json"));
} catch {
  fail("upstream conformance manifest is not valid JSON");
}
for (const failure of upstreamCheckoutPinFailures(
  upstreamManifest,
  readText(".github/workflows/rust-ci.yml"),
)) {
  fail(failure);
}
assertContains(".github/workflows/rust-ci.yml", "cargo-semver-checks@0.52.0");
assertContains(
  ".github/workflows/rust-ci.yml",
  "node scripts/check_release_semver.mjs",
);
assertExists("scripts/check_release_semver.mjs");
assertExists("scripts/prepublished_crates.json");
assertExists("scripts/reused_crate_archives.mjs");
assertExists("scripts/reused_crate_archives.test.mjs");
assertExists("scripts/check_fixture_copies.mjs");
assertExists("scripts/generate_conformance_reports.mjs");
assertExists("scripts/run_upstream_conformance_tests.mjs");
assertExists("scripts/check_upstream_checkout_pins.mjs");
assertExists("scripts/check_wasm_bindgen_cli_pin.mjs");
assertExists("conformance/dependencies.lock.json");
assertExists("scripts/generate_conformance_vectors.mjs");
assertExists("conformance/README.md");
assertExists("conformance/upstream/sources.lock");
assertExists("conformance/concepts.json");
assertExists("conformance/requirements/jose.json");
assertExists("conformance/requirements/oauth.json");
assertExists("conformance/requirements/identity-boundaries.json");
assertExists("conformance/requirements/compression.json");
assertExists("conformance/requirements/cose.json");
assertExists("conformance/requirements/credential.json");
assertExists("conformance/requirements/envelope-profiles.json");
assertExists("conformance/requirements/etsi-eaa.json");
assertExists("conformance/requirements/keys.json");
assertExists("conformance/requirements/jwt.json");
assertExists("conformance/requirements/jwt-vc.json");
assertExists("conformance/requirements/sd-jwt.json");
assertExists("conformance/requirements/mdoc.json");
assertExists("conformance/requirements/x509.json");
assertExists("conformance/requirements/status-revocation.json");
assertExists("conformance/requirements/did-data-integrity.json");
assertExists("conformance/requirements/audit-claims.json");
assertExists("conformance/requirements/vp.json");
assertExists("conformance/requirements/resource-limits.json");
assertExists("conformance/upstream/tests.json");
assertMissing("conformance/results");
assertExists("vectors/README.md");
assertExists("vectors/manifest.json");
assertExists("vectors/sd-jwt-compact.json");
assertExists("vectors/sd-jwt-json-serialization.json");
assertExists("vectors/mdoc-issuer-signed.json");
assertExists("vectors/resource-limits.json");
assertExists("docs/ARCHITECTURE.md");
assertContains("scripts/generate_conformance_reports.mjs", "--output-dir");
assertContains("scripts/generate_conformance_reports.mjs", "SSI source repository must be clean");
assertContains("scripts/generate_conformance_reports.mjs", "Cargo.lock does not resolve the pinned published crypto package");
assertContains("scripts/generate_conformance_reports.mjs", "reallyme.ssi.conformance.bundle.v1");
assertContains(".github/workflows/crates-package-preflight.yml", `default: ${releaseVersionMatch[1]}`);
assertContains("scripts/architecture/inspector/Cargo.toml", `version = "${releaseVersionMatch[1]}"`);
assertContains(".github/workflows/crates-package-preflight.yml", "Generate clean SSI conformance evidence");
assertContains(".github/workflows/crates-package-preflight.yml", "reallyme-ssi-conformance-${{ inputs.version }}-${{ github.sha }}");
assertContains(".github/workflows/crates-release.yml", "Download reviewed conformance evidence");
assertContains("docs/ARCHITECTURE.md", "Rust identity crates expose only `native` and `wasm`");
assertContains("docs/ARCHITECTURE.md", "cargo features named `swift` or `kotlin`");
assertContains("docs/ARCHITECTURE.md", "`conformance-vectors`, `reference-tests`");
assertContains("docs/ARCHITECTURE.md", "`xmlsec-ffi`");
assertContains("docs/ARCHITECTURE.md", "Applications must select a lane");
assertContains("docs/ARCHITECTURE.md", "`crates/oauth` owns reusable OAuth substrate");
assertContains("docs/ARCHITECTURE.md", "endpoint orchestration, HTTP");
assertContains("docs/ARCHITECTURE.md", "[`reallyme/jose`](https://github.com/reallyme/jose)");
assertContains("docs/ARCHITECTURE.md", "[`reallyme/cose`](https://github.com/reallyme/cose)");
assertContains("docs/ARCHITECTURE.md", "`reallyme_ssi::credential::api`");
assertContains("docs/ARCHITECTURE.md", "generated-protobuf surfaces under the SSI facade");
assertContains("docs/ARCHITECTURE.md", "construction and verification of issuer-signed mdoc documents");
assertContains("docs/ARCHITECTURE.md", "SSI has no dependency on `reallyme/zk`");
assertContains("README.md", "Platform packaging is provided by ReallyMe Identity");
assertContains("README.md", "construction and verification of issuer-signed mdoc documents");
assertContains("README.md", "[`reallyme/jose`](https://github.com/reallyme/jose)");
assertContains("README.md", "[`reallyme/cose`](https://github.com/reallyme/cose)");
assertContains("README.md", "`reallyme_ssi::credential::api`");
assertContains("README.md", "`reallyme_ssi::delivery`");
assertContains("README.md", "`reallyme_ssi::trust`");
assertContains("README.md", "actions/workflows/ci.yml/badge.svg");
assertNotContains("README.md", "[![crates.io");
assertNotContains("README.md", "img.shields.io/badge/crates.io");
assertContains("README.md", "actions/workflows/fuzz.yml/badge.svg");
assertMissing(".github/workflows/taxonomy-coverage.yml");
assertContains("conformance/README.md", "Concept Inventory");
assertContains("conformance/README.md", "every local Cargo manifest");
for (const staleLocalCrate of ["`crates/jose`", "`crates/cose`"]) {
  if (readText("README.md").includes(staleLocalCrate)) {
    fail(`README.md still describes ${staleLocalCrate} as a local crate`);
  }
  if (readText("docs/ARCHITECTURE.md").includes(staleLocalCrate)) {
    fail(`docs/ARCHITECTURE.md still describes ${staleLocalCrate} as a local crate`);
  }
}
assertContains("SECURITY.md", "security@really.me");
assertContains("crates/proto/README.md", "`identity.did.v1.DidDocument.context`");
assertDocumentationContains(
  "crates/proto/proto/identity/did/v1/did.proto",
  "Inline JSON-LD object contexts",
);
assertContains("crates/proto/tests/did_generated_tests.rs", "did_me_domain_verification_accepts_spec_wellknown_json_key");
assertContains("crates/proto/tests/did_generated_tests.rs", 'assert!(!object.contains_key("wellKnown"))');
assertContains("crates/envelopes/mdoc/tests/mdoc_tests.rs", "issues_and_verifies_issuer_signed_mdoc");
assertContains("crates/envelopes/mdoc/src/device_auth.rs", "validate_device_auth");
assertContains("crates/envelopes/mdoc/src/device_auth.rs", "DEVICE_AUTHENTICATION_CONTEXT");
assertContains("scripts/proto-workspace.sh", '"me-id/protos"');
assertContains("scripts/generate-protos.sh", "sync-did-crypto-proto-boundary.mjs");
assertContains(
  "scripts/sync-did-crypto-proto-boundary.mjs",
  "reallyme_crypto_proto::generated::proto::reallyme",
);
assertContains("scripts/check-proto-contract.sh", "reallyme.crypto.v1.CryptoAlgorithmIdentifier");
assertContains("scripts/check-proto-contract.sh", "reallyme.identity.common.v1");
assertContains("scripts/check-proto-contract.sh", "reallyme.identity_core.v1");
assertContains(".github/workflows/rust-ci.yml", "node --test scripts/*.test.mjs scripts/architecture/tests/*.test.mjs");
const caretRequirements = (path) => new Map(
  [...readText(path).matchAll(/^([a-z0-9-]+) = \{ (?:package = "[a-z0-9-]+", )?version = "\^([0-9]+\.[0-9]+\.[0-9]+)"/gmu)]
    .map(([, name, version]) => [name, version]),
);
const sharedRequirements = caretRequirements("Cargo.toml");
const fuzzRequirements = caretRequirements("fuzz/Cargo.toml");
for (const family of ["codec", "cose", "crypto", "jose"]) {
  const dependency = `reallyme-${family}`;
  const version = sharedRequirements.get(dependency);
  if (version === undefined || sharedRequirements.get(`${dependency}-proto`) !== version) {
    fail(`${dependency} and its protobuf crate must use matching stable caret requirements`);
  }
  if (family === "jose") {
    assertContains("Cargo.toml", `envelopes-jwt = { package = "${dependency}", version = "^${version}"`);
  } else if (fuzzRequirements.get(dependency) !== version) {
    fail(`fuzz/Cargo.toml must use the workspace caret requirement for ${dependency}`);
  }
}
assertContains("crates/proto/Cargo.toml", "reallyme-crypto-proto/generated");
assertContains("crates/envelopes/mdoc/Cargo.toml", "reallyme-cose = { workspace = true }");
assertContains("crates/envelopes/sd_jwt/Cargo.toml", "reallyme-jose = { workspace = true }");
assertContains("crates/envelopes/jwt_vc/Cargo.toml", "reallyme-jose = { workspace = true }");
assertContains("crates/proto/proto/identity/presentation/v1/presentation.proto", "message VpVerificationReport");
assertContains("crates/proto/proto/identity/presentation/v1/presentation.proto", "enum VpVerificationOutcome");
assertContains("crates/proto/proto/identity/presentation/v1/presentation.proto", "enum VpFailureClass");
assertContains("crates/presentation/api/src/report.rs", "to_proto_summary");
assertContains("crates/presentation/api/src/report.rs", "TryFrom<EnumValue<presentation_pb::VpFailureClass>>");
assertContains("crates/proto/proto/identity/trust/v1/trust.proto", "message TrustDecision");
assertContains("crates/proto/proto/identity/trust/v1/trust.proto", "enum TrustDecisionFailure");
assertContains("crates/proto/proto/identity/trust/v1/trust.proto", "enum AuthorizationPurpose");
assertContains("crates/trust/facade/src/dto.rs", "TryFrom<EnumValue<trust_pb::TrustDecisionFailure>>");
assertContains("crates/trust/facade/src/dto.rs", "impl From<&TrustDecision> for trust_pb::TrustDecision");
assertContains("crates/trust/api/src/dto.rs", "pub use reallyme_trust::dto::{");
assertContains("scripts/check-protos-fresh.sh", "scripts/generate-protos.sh");
assertContains("scripts/check-protos-fresh.sh", 'diff -qr "${SNAPSHOT_DIR}/keys" "${PRIVATE_KEYS_DIR}"');
assertContains("scripts/check-protos-fresh.sh", "crates/proto/src/generated/buffa");
assertContains(
  "crates/proto/src/stack_error.rs",
  "identity_core_stack_error_from_enum_value",
);
assertContains(
  "crates/proto/src/stack_error.rs",
  "IDENTITY_STACK_ERROR_DOMAIN_IDENTITY_CORE",
);

const rustVerification = { workflow: ".github/workflows/rust-ci.yml" };
shared.assertRustReleasePolicy({
  release: { ...rustVerification, job: "release-tests", step: "Test on the release toolchain" },
  msrv: publicPackageManifests.map((manifest) => {
    const [, name] = /^name = "([^"]+)"$/mu.exec(readText(manifest)) ?? [];
    if (!name) fail(`${manifest} must declare a public package name`);
    return { ...rustVerification, package: name, job: "msrv", step: `Test ${name} at its declared MSRV` };
  }),
  dependencyReview: { ...rustVerification, job: "dependency-review", step: "Dependency policy" },
});

// Resolve generated-source exclusions only after the inexpensive manifest,
// workflow and package checks. Both gates require verified regeneration.
shared.assertSpdxHeaders({
  exclusions: [
    ...Array.from(standardPackageHeaders, ([path, reason]) => ({ path, reason })),
    ...generatedRustPrefixes.map((path) => ({ path, reason: "generated" })),
    {
      path: "crates/credential/vc/ietf-sd-jwt/tests/demos.rs",
      reason: "third-party",
    },
    {
      path: "crates/credential/vc/ietf-sd-jwt/tests/utils/fixtures.rs",
      reason: "third-party",
    },
    {
      path: "crates/credential/vc/ietf-sd-jwt/tests/utils/mod.rs",
      reason: "third-party",
    },
    { path: "vectors/ietf-sd-jwt", reason: "third-party" },
    {
      path: "crates/envelopes/sd_jwt/tests/vectors/ietf-sd-jwt",
      reason: "third-party",
    },
  ],
  requireExclusionsMatched: true,
  requireExclusionReasons: true,
  copyright:
    "SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved",
  license: "SPDX-License-Identifier: MIT OR Apache-2.0",
});

shared.assertRustSourcePolicy({
  roots: ["."],
  generatedPrefixes: generatedRustPrefixes,
  baselinePath: null,
  productionTargetLines: 500,
  productionHardLines: 500,
  testTargetLines: 800,
  testHardLines: 800,
  moduleHardLines: 100,
  forbidWildcardImports: true,
  forbidInlineTests: true,
  forbidSubstantiveFacades: true,
  forbidPanickingProductionCode: true,
  forbidDynamicErrorSurfaces: true,
});

console.log("release readiness checks passed");
