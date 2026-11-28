// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";
import { devNull } from "node:os";

export class RepositoryPrivacyError extends Error {
  constructor(code) {
    super(code);
    this.name = "RepositoryPrivacyError";
    this.code = code;
  }
}

function git(root, args, input, allowed = [0]) {
  const result = spawnSync("git", args, {
    cwd: root, input, maxBuffer: 32 * 1024 * 1024, timeout: 60_000,
    env: { ...process.env, GIT_OPTIONAL_LOCKS: "0" },
  });
  if (result.error !== undefined || !allowed.includes(result.status)) {
    throw new RepositoryPrivacyError("git-failed");
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(result.stdout);
  } catch {
    throw new RepositoryPrivacyError("invalid-path-encoding");
  }
}

/** Enumerate public source paths without descending into ignored local storage. */
export function repositorySourcePaths(root) {
  const paths = [...new Set(git(root, [
    "ls-files", "--cached", "--others", "--exclude-standard", "-z",
  ]).split("\0").filter(Boolean))];
  if (paths.length === 0) return [];
  const raw = git(root, [
    "-c", `core.excludesFile=${devNull}`, "check-ignore", "--no-index", "--stdin", "-z", "-v",
  ], paths.join("\0") + "\0", [0, 1]);
  const fields = raw.split("\0");
  if (fields.pop() !== "" || fields.length % 4 !== 0) {
    throw new RepositoryPrivacyError("invalid-ignore-output");
  }
  const excluded = new Set();
  for (let index = 0; index < fields.length; index += 4) {
    const [source, , pattern, path] = fields.slice(index, index + 4);
    if ((source === ".gitignore" || source.endsWith("/.gitignore")) && !pattern.startsWith("!")) {
      excluded.add(path);
    }
  }
  return paths.filter((path) => !excluded.has(path)).sort();
}
