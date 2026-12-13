#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { inspectRepository } from "./architecture/inspect.mjs";
import { errorMappingFacts, REQUIRED_PUBLIC_ERRORS } from "./architecture/rust-policy.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");

// Each listed public error must remain normalizable even if its mapping is
// moved to a focused module. Both trust API packages are checked independently.
const { findings, checked } = errorMappingFacts(inspectRepository(root), REQUIRED_PUBLIC_ERRORS);
for (const entry of findings) console.error(`${entry.path}:${entry.line ?? 1}: ${entry.symbol}: ${entry.reason ?? "owned error mapping must be exhaustive"}`);
if (findings.length) process.exitCode = 1;
else console.log(`Error mapping boundaries: ${checked} owned mappings checked.`);
