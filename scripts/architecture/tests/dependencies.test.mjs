// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { resolve } from "node:path";
import { inspectSyntax } from "../inspect.mjs";
import { dependencyFindings } from "../dependencies.mjs";

const root = resolve(import.meta.dirname, "../../..");
const policy = { sharedPackages: ["reallyme-crypto"], forbidden: ["sha1", "foreign-types"], general: [], narrow: ["openssl"] };
function check(manifest, source = "", workspace = "") {
  const facts = inspectSyntax(root, [{ path: "crates/fixture/src/lib.rs", source }], [
    { path: "Cargo.toml", source: `[workspace]\n${workspace}` },
    { path: "crates/fixture/Cargo.toml", source: `[package]\nname="fixture"\nversion="0.1.0"\n${manifest}` },
  ]);
  return dependencyFindings(facts, policy);
}

test("renaming, multiline, dotted, build, dev and target tables cannot hide primitives", () => {
  for (const declaration of [
    '[dependencies]\ncrypto = { package="sha1", version="0.10" }',
    '[dependencies.crypto]\npackage="sha1"\nversion="0.10"',
    '[build-dependencies]\ncrypto.package="sha1"\ncrypto.version="0.10"',
    '[dev-dependencies]\ncrypto={package="sha1",version="0.10"}',
    '[target.\'cfg(unix)\'.dependencies]\ncrypto={package="sha1",version="0.10"}',
  ]) assert.ok(check(declaration).some((entry) => entry.package === "sha1"));
});

test("workspace aliases resolve to the actual package", () => {
  assert.ok(check('[dependencies]\ncrypto.workspace=true', "", '[workspace.dependencies]\ncrypto={package="sha1",version="0.10"}').some((entry) => entry.package === "sha1"));
  assert.ok(check('[dependencies]\nmissing.workspace=true').some((entry) => entry.reason === "unresolved-workspace-dependency"));
});

test("unknown dependencies and unclassified shared leaves fail closed", () => {
  assert.ok(check('[dependencies]\nnew_crypto="1"').some((entry) => entry.reason === "unclassified-dependency"));
  assert.ok(check('[dependencies]\nreallyme-crypto-unclassified="1"').some((entry) => entry.reason === "unclassified-dependency"));
  assert.deepEqual(check('[dependencies]\nreallyme-crypto="1"'), []);
  assert.ok(check('[dependencies]\nreallyme-crypto={path="../../replacement"}').some((entry) => entry.reason === "published-shared-package-required"));
});

test("qualified expressions, nested use groups, extern aliases and macro tokens are covered", () => {
  for (const source of [
    'fn f(){let _ = ::sha1::Sha1::new();}',
    'use sha1::{self as digest, Sha1}; fn f(){digest::Sha1::new();}',
    'extern crate sha1 as digest; fn f(){digest::Sha1::new();}',
    'macro_rules! hidden{()=>{sha1::Sha1::new()}}',
  ]) assert.ok(check("", source).some((entry) => entry.rule === "primitive-reference"));
  assert.deepEqual(check("", 'fn f(){let _ = "sha1::Sha1::new()";} /* use sha1::Sha1; */'), []);
});

test("stale foreign-types allowance is gone and parser owners require exact records", () => {
  assert.ok(check('[dependencies]\nforeign-types="1"').some((entry) => entry.reason === "shared-facade-required"));
  assert.ok(check('[dependencies]\nopenssl="1"').some((entry) => entry.rule === "dependency-owner" && entry.fingerprint.length === 64));
  const original = check('[dependencies]\nopenssl="1"').find((entry) => entry.rule === "dependency-owner");
  const changed = check('[dependencies]\nopenssl={version="1",features=["vendored"]}').find((entry) => entry.rule === "dependency-owner");
  assert.notEqual(original.fingerprint, changed.fingerprint);
});

test("invalid TOML is rejected instead of partially matched", () => {
  assert.throws(() => check('[dependencies]\nkey = { package = "private-input"'), (error) => error.message.includes("invalid TOML") && !error.message.includes("private-input"));
});
