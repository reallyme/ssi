#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved

// SPDX-License-Identifier: MIT OR Apache-2.0

import { evidenceBytes } from "./release_evidence_contract.mjs";
import { mkdirSync, writeFileSync } from "node:fs";

const FULL_SHA_PATTERN = /^[0-9a-f]{40}$/u;
const POSITIVE_INTEGER_PATTERN = /^[1-9][0-9]*$/u;
const REPOSITORY_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/u;
const VERSION_PATTERN = /^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$/u;
const OUTPUT_DIRECTORY = "release-attestation";
const OUTPUT_PATH = `${OUTPUT_DIRECTORY}/crates-preflight.json`;

const fail = (code) => {
  console.error(`release attestation creation failed: ${code}`);
  process.exit(1);
};

const parsePositiveInteger = (value, code) => {
  if (typeof value !== "string" || !POSITIVE_INTEGER_PATTERN.test(value)) {
    fail(code);
  }
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed)) {
    fail(code);
  }
  return parsed;
};

// Preflight and publication use the same byte representation. Every field
// is known independently at verification time, including the manifest digest.
export function attestationBytes({ repository, runId, rustCiRunId, releaseSha, releaseVersion, manifestSha256 }) {
  const attestation = {
    schema: "reallyme.ssi.crates_preflight.v3",
    repository,
    workflow: "crates-package-preflight.yml",
    run_id: runId,
    run_attempt: 1,
    rust_ci_run_id: rustCiRunId,
    release_sha: releaseSha,
    version: releaseVersion,
    conformance_manifest_sha256: manifestSha256,
  };
  return evidenceBytes("CratesPreflight", attestation);
}

if (import.meta.main) {
  const repository = process.env.GITHUB_REPOSITORY;
  const releaseSha = process.env.RELEASE_SHA;
  const version = process.env.RELEASE_VERSION;
  if (typeof repository !== "string" || !REPOSITORY_PATTERN.test(repository)) {
    fail("invalid-repository");
  }
  if (typeof releaseSha !== "string" || !FULL_SHA_PATTERN.test(releaseSha)) {
    fail("invalid-release-sha");
  }
  if (typeof version !== "string" || !VERSION_PATTERN.test(version)) {
    fail("invalid-release-version");
  }
  const runId = parsePositiveInteger(process.env.GITHUB_RUN_ID, "invalid-run-id");
  const runAttempt = parsePositiveInteger(process.env.GITHUB_RUN_ATTEMPT, "invalid-run-attempt");
  const rustCiRunId = parsePositiveInteger(process.env.RUST_CI_RUN_ID, "invalid-rust-ci-run-id");
  if (runAttempt !== 1) {
    fail("rerun-cannot-create-release-attestation");
  }

  const manifestSha256 = process.env.CONFORMANCE_MANIFEST_SHA256;
  if (typeof manifestSha256 !== "string" || !/^[0-9a-f]{64}$/u.test(manifestSha256)) {
    fail("invalid-conformance-manifest-digest");
  }
  const bytes = attestationBytes({
    repository, runId, rustCiRunId, releaseSha, releaseVersion: version, manifestSha256,
  });

  try {
    mkdirSync(OUTPUT_DIRECTORY, { recursive: true });
    writeFileSync(OUTPUT_PATH, bytes, {
      flag: "wx",
      mode: 0o600,
    });
  } catch {
    fail("attestation-write-failed");
  }
  console.log("reviewed crates package attestation written");
}
