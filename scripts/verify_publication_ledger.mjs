// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { createHash } from "node:crypto";
import { readReleaseEvidence } from "./read_release_evidence.mjs";
import { parseReleaseEvidence } from "./release_evidence_contract.mjs";

// A complete ledger must describe the exact upload order. A partial ledger is
// retained for recovery, but it cannot authorize a release or produce links.
export function completedPublication(bytes, digest, sha, version) {
  if (!bytes || createHash("sha256").update(bytes).digest("hex") !== digest) return null;
  const ledger = parseReleaseEvidence("PublicationLedger", bytes);
  if (!ledger || ledger.repository !== "reallyme/ssi" || ledger.state !== "completed" ||
      ledger.source_commit !== sha || ledger.release_version !== version ||
      !/^[0-9a-f]{40}$/u.test(sha) || !/^\d+\.\d+\.\d+$/u.test(version) ||
      ledger.crates.length !== 36) return null;
  const names = new Set();
  for (const crate of ledger.crates) {
    if (!/^reallyme-[a-z0-9-]+$/u.test(crate.name) || names.has(crate.name) ||
        crate.publish_order !== names.size || !["published", "verified_existing"].includes(crate.state) ||
        !/^[0-9a-f]{40}$/u.test(crate.source_commit) || !/^\d+\.\d+\.\d+$/u.test(crate.version) ||
        (crate.state === "published" && (crate.source_commit !== sha || crate.version !== version))) return null;
    names.add(crate.name);
  }
  return ledger;
}

if (import.meta.main) {
  const { PUBLICATION_LEDGER_PATH, PUBLICATION_LEDGER_SHA256, RELEASE_SHA, RELEASE_VERSION } = process.env;
  let ledger;
  try {
    ledger = completedPublication(readReleaseEvidence(PUBLICATION_LEDGER_PATH, 131072),
      PUBLICATION_LEDGER_SHA256, RELEASE_SHA, RELEASE_VERSION);
  } catch {
    // Keep the source path, filesystem diagnostics and ledger contents private.
  }
  if (!ledger) {
    process.stderr.write("Publication ledger does not match the completed release.\n");
    process.exitCode = 1;
  } else if (process.argv[2] === "--summary") {
    for (const crate of ledger.crates) {
      console.log(`- [${crate.name} ${crate.version}](https://crates.io/crates/${crate.name}/${crate.version})`);
    }
  }
}
