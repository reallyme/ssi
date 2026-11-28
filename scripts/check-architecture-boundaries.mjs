#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { inspectRepository } from "./architecture/inspect.mjs";
import { architectureFindings } from "./architecture/check.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const facts = inspectRepository(root);
const findings = ["dependencies", "proto", "errors"].flatMap((scope) => architectureFindings(root, scope, facts));
if (process.argv.includes("--json")) console.log(JSON.stringify({ schema: "reallyme.ssi.architecture.findings.v1", findings }, null, 2));
else {
  for (const entry of findings) console.error(`${entry.path}:${entry.line ?? 1}: ${entry.rule}: ${entry.symbol} (${entry.reason ?? "review-record-required"})`);
  console.log(`Architecture boundaries: ${findings.length} unresolved findings.`);
}
if (findings.length) process.exitCode = 1;
