// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";

// Bind the size check and the read to the same regular file. A replacement
// symlink, a pipe or a growing download must not turn a bounded check into
// an unbounded read. Both release workflows run on Linux.
export function readReleaseEvidence(path, limit) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size === 0 || stat.size > limit) return null;
    const bytes = Buffer.alloc(stat.size);
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(fd, bytes, offset, bytes.length - offset, null);
      if (count === 0) return null;
      offset += count;
    }
    return readSync(fd, Buffer.alloc(1), 0, 1, null) === 0 ? bytes : null;
  } finally {
    closeSync(fd);
  }
}

// Both SSI evidence writers emit two-space JSON and a final newline. Check
// the original bytes before trusting any fields. A decoder that discarded
// duplicate names or rounded an integer cannot reproduce that representation.
export function parseReleaseEvidence(bytes) {
  if (bytes === null) return null;
  try {
    const value = JSON.parse(bytes);
    return bytes.equals(Buffer.from(`${JSON.stringify(value, null, 2)}\n`)) ? value : null;
  } catch {
    // Syntax errors can contain fragments of the input.
    return null;
  }
}
