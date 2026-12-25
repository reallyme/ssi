// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";
import { nativeViews } from "./native-api.mjs";
import { inputProjections } from "./input-projections.mjs";

// Resolve extensions using the definitions in the request itself. Converting
// via a plain descriptor JSON serializer would discard visibility options.
const result = spawnSync("buf", ["build", "-#format=binpb", "--as-file-descriptor-set", "--output", "-#format=json"], {
  stdio: ["inherit", "pipe", "pipe"], maxBuffer: 32 * 1024 * 1024, timeout: 120000,
});
if (result.status !== 0) throw new TypeError("Invalid plugin descriptor set");
const descriptors = JSON.parse(result.stdout.toString("utf8"));
const entries = [...nativeViews(descriptors), ...inputProjections(descriptors)];
if (new Map(entries).size !== entries.length) throw new TypeError("Duplicate native projection");
// Buf owns the plugin wire format. The Rust driver validates the returned
// file list before allowing Buf to materialize any of the package paths.
const response = spawnSync("buf", [
  "convert", "crates/proto/tools/plugin", "--type", "google.protobuf.compiler.CodeGeneratorResponse",
  "--from", "-#format=json", "--to", "-#format=binpb",
], {
  input: JSON.stringify({ file: entries.map(([name, content]) => ({ name, content })) }),
  maxBuffer: 32 * 1024 * 1024, timeout: 120000,
});
if (response.status !== 0) throw new TypeError("Invalid native generator response");
process.stdout.write(response.stdout);
