#!/usr/bin/env node
// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = dirname(fileURLToPath(import.meta.url));
const identityRoot = dirname(scriptDir);

// The public compatibility path belongs in the facade, outside generated files.
const protoFacade = readFileSync(join(identityRoot, "crates/proto/src/generated.rs"), "utf8");
if (!protoFacade.includes("pub use reallyme_crypto_proto::generated::proto::reallyme::crypto;")) {
  throw new Error("missing Crypto protobuf facade re-export");
}
