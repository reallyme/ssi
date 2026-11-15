#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = dirname(fileURLToPath(import.meta.url));
const identityRoot = dirname(scriptDir);
const generatedRoot = join(
  identityRoot,
  "crates/proto/src/generated/buffa",
);
const generatedMod = join(generatedRoot, "mod.rs");
const cryptoReexport =
  "    pub use reallyme_crypto_proto::generated::proto::reallyme::crypto;\n";

// Generation uses the package-owned Crypto bindings through extern_path.
// Keep the public Rust module path available to callers of the SSI proto crate.
const source = readFileSync(generatedMod, "utf8");
if (source.includes(cryptoReexport)) {
  process.exit(0);
}

const reallyMeModule = "pub mod reallyme {\n";
if (!source.includes(reallyMeModule)) {
  process.exit(1);
}

writeFileSync(
  generatedMod,
  source.replace(reallyMeModule, `${reallyMeModule}${cryptoReexport}`),
);
