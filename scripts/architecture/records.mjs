// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

export const findingKey = (entry) => JSON.stringify([entry.rule, entry.path, entry.symbol, entry.kind ?? null, entry.target ?? null]);

function validDate(value) {
  return typeof value === "string" && /^\d{4}-\d{2}-\d{2}$/u.test(value) &&
    Number.isFinite(Date.parse(value)) && new Date(value).toISOString().slice(0, 10) === value;
}

export function applyRecords(findings, register, today, evidenceExists = () => true) {
  const remaining = new Map(findings.map((entry) => [findingKey(entry), entry]));
  const failures = [];
  const seen = new Set();
  const ids = new Set();
  for (const record of register.records) {
    const key = findingKey(record);
    const finding = remaining.get(key);
    const validStatus = ["policy-binding", "approved", "deferred", "pending"].includes(record.status);
    if (seen.has(key) || ids.has(record.id) || !validStatus || !finding || !/^[a-f0-9]{64}$/u.test(record.fingerprint ?? "") || record.fingerprint !== finding.fingerprint) {
      failures.push({ rule: "architecture-record", path: "contracts/architecture/records.json", symbol: record.id, reason: seen.has(key) ? "duplicate-record" : "stale-or-invalid-record" });
      continue;
    }
    seen.add(key);
    ids.add(record.id);
    if (![record.id, record.rationale, record.owner, record.evidence].every((value) => typeof value === "string" && value.trim()) || !evidenceExists(record.evidence) || !validDate(record.reviewBy) || record.reviewBy < today) {
      failures.push({ ...finding, reason: "incomplete-or-expired-record" });
      continue;
    }
    // Existing code is not evidence of approval. A pending inventory entry
    // improves diagnostics but deliberately does not make the check pass.
    if (record.status === "pending" || record.status === "deferred") {
      failures.push({ ...finding, reason: `${record.status}-architecture-review`, record: record.id });
    } else if (record.status === "approved" && (![record.approvedBy, record.decision].every((value) => typeof value === "string" && value.trim()) || !validDate(record.approvedOn) || record.approvedOn > today || !evidenceExists(record.decision))) {
      failures.push({ ...finding, reason: "missing-approval-evidence" });
    } else if (record.status === "policy-binding" && record.rule === "public-serialized-record") {
      failures.push({ ...finding, reason: "schema-owned-serialized-record-required" });
    } else if (record.status === "policy-binding" && !["external-wire", "generated-adapter", "open-json", "parser-owner", "host-macro"].includes(record.basis)) {
      failures.push({ ...finding, reason: "invalid-policy-binding" });
    }
    remaining.delete(key);
  }
  return [...remaining.values(), ...failures];
}
