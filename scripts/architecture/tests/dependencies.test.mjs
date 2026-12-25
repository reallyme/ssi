// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { resolve } from "node:path";
import { fingerprint, inspectSyntax } from "../inspect.mjs";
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

test("foreign-types stays restricted and parser owners require exact records", () => {
  assert.ok(check('[dependencies]\nforeign-types="1"').some((entry) => entry.reason === "shared-facade-required"));
  assert.ok(check('[dependencies]\nopenssl="1"').some((entry) => entry.rule === "dependency-owner" && entry.fingerprint.length === 64));
  const original = check('[dependencies]\nopenssl="1"').find((entry) => entry.rule === "dependency-owner");
  const changed = check('[dependencies]\nopenssl={version="1",features=["vendored"]}').find((entry) => entry.rule === "dependency-owner");
  assert.notEqual(original.fingerprint, changed.fingerprint);
});

test("protocol adapters are confined to the reviewed declaration and source file", () => {
  const manifest = "crates/fixture/Cargo.toml";
  const adapter = "crates/fixture/src/protocol.rs";
  const facts = inspectSyntax(root, [{ path: adapter, source: "use foreign_types::ForeignTypeRef;" }], [
    { path: manifest, source: '[package]\nname="fixture"\nversion="0.1.0"\n[dependencies]\nforeign-types="0.3.2"' },
  ]);
  const declaration = facts.manifests[0].dependencies[0];
  const binding = {
    manifest,
    package: declaration.package,
    kind: declaration.kind,
    target: declaration.target,
    declarationSha256: fingerprint({ tokens: JSON.stringify({ ...declaration, workspaceDefinition: null }) }),
    sources: [adapter],
    rationale: "External protocol backend handle",
  };
  const scoped = { ...policy, protocolAdapters: [binding] };
  assert.deepEqual(dependencyFindings(facts, scoped), []);

  const moved = { ...facts, rust: facts.rust.map((file) => ({ ...file, path: "crates/fixture/src/lib.rs" })) };
  assert.ok(dependencyFindings(moved, scoped).some((entry) => entry.rule === "primitive-reference"));
  assert.ok(dependencyFindings(moved, scoped).some((entry) => entry.reason === "unused-protocol-adapter-binding"));

  const changed = {
    ...facts,
    manifests: facts.manifests.map((file) => ({
      ...file,
      dependencies: file.dependencies.map((entry) => ({ ...entry, definition: '"0.3.3"' })),
    })),
  };
  assert.ok(dependencyFindings(changed, scoped).some((entry) => entry.rule === "dependency"));
  assert.ok(dependencyFindings(changed, scoped).some((entry) => entry.rule === "primitive-reference"));

  const foreignPath = { ...scoped, protocolAdapters: [{ ...binding, sources: ["crates/other/src/protocol.rs"] }] };
  assert.throws(() => dependencyFindings(facts, foreignPath), /invalid protocol adapter binding/u);
});

test("invalid TOML is rejected instead of partially matched", () => {
  assert.throws(() => check('[dependencies]\nkey = { package = "private-input"'), (error) => error.message.includes("invalid TOML") && !error.message.includes("private-input"));
});

test("standalone architecture tools must mirror the workspace error dependency", () => {
  const manifest = (path, definition, kind = "dependencies") => ({
    path, dependencies: [{ package: "thiserror", alias: "thiserror", kind, definition }],
  });
  const workspace = manifest("Cargo.toml", '"^2.0.21"', "workspace");
  function rejects(path, definition) {
    const facts = { rust: [], manifests: [workspace, manifest(path, definition)] };
    return dependencyFindings(facts, policy).some((entry) => entry.reason === "workspace-error-version-required");
  }
  for (const tool of ["generator", "inspector"]) {
    const path = `scripts/architecture/${tool}/Cargo.toml`;
    assert.equal(rejects(path, ' "^2.0.21"'), false);
    assert.equal(rejects(path, '"^1"'), true);
    assert.equal(rejects(path, '{ path = "../shadow" }'), true);
  }
  assert.equal(rejects("crates/fixture/Cargo.toml", '"^2.0.21"'), true);
});
