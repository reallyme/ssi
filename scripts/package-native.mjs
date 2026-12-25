// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

import { copyFileSync, mkdirSync, readdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const generated = resolve(root, "crates/proto/native/generated");
for (const entry of readdirSync(generated, { recursive: true, withFileTypes: true })) {
  if (entry.isDirectory()) continue;
  const source = resolve(entry.parentPath, entry.name);
  const path = source.slice(generated.length + 1);
  if (!entry.isFile() || !/^crates\/(?:[\w-]+\/)+src\/(?:[\w-]+\/)*generated\/\w+_(?:api|projection)\.rs$/u.test(path)) {
    throw new TypeError("Unexpected native projection path");
  }
  const target = resolve(root, path);
  mkdirSync(dirname(target), { recursive: true });
  copyFileSync(source, target);
}
