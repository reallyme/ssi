// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { archiveDependencyFailures, publicReleaseGraphFailures } from "./public_release_graph_core.mjs";

const registry = "registry+https://github.com/rust-lang/crates.io-index";
const releasedPeer = (name, dependencies = []) => ({
  name,
  version: "0.4.1",
  publish: null,
  dependencies,
});
const selection = { features: [], optional: false, uses_default_features: true };
const dependency = (name, req = "^0.4.1") => ({
  ...selection,
  name,
  req,
  source: null,
  path: `/workspace/${name}`,
});
const fixture = () => ({
  packages: [
    releasedPeer("reallyme-credential", [dependency("reallyme-trust-x509", "^0.4.1")]),
    releasedPeer("reallyme-trust-x509"),
    releasedPeer("reallyme-trust-core", [dependency("reallyme-trust-x509", "^0.4.1")]),
    releasedPeer("reallyme-revocation"),
    releasedPeer("reallyme-ssi-proto"),
    {
      name: "reallyme-trust",
      version: "0.4.1",
      publish: null,
      dependencies: [
        dependency("reallyme-trust-x509"),
        dependency("reallyme-trust-core"),
        dependency("reallyme-revocation"),
        dependency("reallyme-ssi-proto"),
      ],
    },
  ],
});
test("accepts a unified public SSI release", () => {
  assert.deepEqual(publicReleaseGraphFailures(fixture()), []);
});

test("rejects a facade-only patch unsupported by the release workflow", () => {
  const graph = fixture();
  graph.packages.at(-1).version = "0.4.2";
  assert.match(publicReleaseGraphFailures(graph).join("; "), /trust facade must share/u);
});

test("rejects a released peer in a unified workspace release", () => {
  const graph = fixture();
  graph.packages.at(-1).dependencies[0].source = registry;
  graph.packages.at(-1).dependencies[0].path = null;
  assert.match(publicReleaseGraphFailures(graph).join("; "), /workspace reallyme-trust-x509/u);
});

test("rejects a registry copy in a private workspace crate", () => {
  const graph = fixture();
  graph.packages.push({
    name: "identity-credential-trust-api",
    version: "0.4.1",
    publish: [],
    dependencies: [{ ...dependency("reallyme-trust-core"), source: registry, path: null }],
  });
  assert.match(publicReleaseGraphFailures(graph).join("; "), /identity-credential-trust-api must consume the 0\.4\.1 workspace reallyme-trust-core/u);
});

test("rejects the stale 0.4.0 facade pin that escaped the 0.4.1 release", () => {
  const graph = fixture();
  graph.packages.at(-1).dependencies[0].req = "=0.4.0";
  assert.match(publicReleaseGraphFailures(graph).join("; "), /reallyme-trust-x509.*0\.4\.0/u);
});

test("rejects exact pins to the current version of a public workspace peer", () => {
  const graph = fixture();
  graph.packages.at(-1).dependencies[0].req = "=0.4.1";
  assert.match(publicReleaseGraphFailures(graph).join("; "), /reallyme-trust-x509 =0\.4\.1; expected \^0\.4\.1/u);
});

test("requires a caret range for ReallyMe registry dependencies", () => {
  const graph = fixture();
  const external = { name: "reallyme-buffa", req: "^0.1.5", source: registry };
  graph.packages[0].dependencies.push(external);
  assert.deepEqual(publicReleaseGraphFailures(graph), []);
  external.req = "=0.1.5";
  assert.match(publicReleaseGraphFailures(graph).join("; "), /caret requirement for reallyme-buffa/u);
});

test("rejects stale pins in other public SSI packages", () => {
  const graph = fixture();
  graph.packages[0].dependencies[0].req = "^0.4.0";
  assert.match(publicReleaseGraphFailures(graph).join("; "), /reallyme-credential.*0\.4\.0/u);
});

test("rejects stale public-package pins from source-only SSI crates", () => {
  const graph = fixture();
  graph.packages.push({
    name: "identity-credential-trust-api",
    version: "0.4.1",
    publish: [],
    dependencies: [dependency("reallyme-trust-core", "^0.4.0")],
  });
  assert.match(publicReleaseGraphFailures(graph).join("; "), /identity-credential-trust-api.*0\.4\.0/u);
});

test("rejects a local copy of a facade dependency", () => {
  const graph = fixture();
  graph.packages.at(-1).dependencies[0].source = registry;
  graph.packages.at(-1).dependencies[0].path = null;
  assert.match(publicReleaseGraphFailures(graph).join("; "), /workspace reallyme-trust-x509/u);
});

test("rejects a missing public facade dependency", () => {
  const graph = fixture();
  graph.packages.at(-1).dependencies.pop();
  assert.match(publicReleaseGraphFailures(graph).join("; "), /missing required public peer reallyme-ssi-proto/u);
});

test("rejects a version split among public SSI peer packages", () => {
  const graph = fixture();
  graph.packages[1].version = "0.4.0";
  assert.match(publicReleaseGraphFailures(graph).join("; "), /reallyme-trust-x509 is 0\.4\.0/u);
});

for (const kind of [null, "build", "dev"]) {
  test(`rejects an unpublished ${kind ?? "normal"} path dependency of a public crate`, () => {
    const graph = fixture();
    graph.packages[0].dependencies.push({ ...dependency("private-helper"), kind });
    assert.match(publicReleaseGraphFailures(graph).join("; "), /unpublished workspace package private-helper/u);
  });
}

test("rejects a Git dependency in a public crate", () => {
  const graph = fixture();
  graph.packages[0].dependencies.push({
    name: "external-helper",
    source: "git+https://example.invalid/helper",
    path: null,
  });
  assert.match(publicReleaseGraphFailures(graph).join("; "), /Git package external-helper/u);
});

test("rejects any public package outside the ReallyMe namespace", () => {
  const graph = fixture();
  graph.packages.push(releasedPeer("unprefixed-component"));
  assert.match(publicReleaseGraphFailures(graph).join("; "),
    /unprefixed-component must use the reallyme- package namespace/u);
});

test("archive inspection checks registry requirements by alias, target and kind", () => {
  const source = releasedPeer("reallyme-example", [
    { ...dependency("reallyme-peer"), rename: "workspace-peer" },
    { ...selection, name: "reallyme-crypto", rename: "crypto", req: "^0.5.3", source: registry },
    { ...selection, name: "reallyme-crypto", rename: "crypto", req: "^0.5.4", source: registry,
      kind: "dev", target: 'cfg(target_arch = "wasm32")' },
  ]);
  const archive = releasedPeer(source.name, source.dependencies.map((dep) => ({
    ...dep, path: null, source: registry,
  })));
  assert.deepEqual(archiveDependencyFailures(source, archive), []);

  archive.dependencies[1].req = "=0.5.3";
  archive.dependencies[2].target = null;
  assert.deepEqual(archiveDependencyFailures(source, archive), [
    "reallyme-example archive dependency crypto changed its requirement from ^0.5.3 to =0.5.3",
    "reallyme-example archive dependency crypto is missing",
    "reallyme-example archive introduced dependency crypto",
  ]);
});

test("archive inspection rejects workspace paths in normalized crate dependencies", () => {
  const source = releasedPeer("reallyme-example", [dependency("reallyme-peer")]);
  assert.deepEqual(archiveDependencyFailures(source, source), [
    "reallyme-example archive dependency reallyme-peer must resolve from crates.io",
  ]);
});

test("normalized archives preserve registry, provider features and edge multiplicity", () => {
  const peer = { ...dependency("reallyme-peer"), optional: true, uses_default_features: false,
    features: ["json", "zeroize"] };
  const packaged = { ...peer, path: null, source: registry, features: ["zeroize", "json"] };
  const source = releasedPeer("reallyme-example", [peer]);
  const inspect = (...edges) => archiveDependencyFailures(source, releasedPeer(source.name, edges));
  assert.deepEqual(inspect(packaged), []);
  for (const change of [
    { optional: false }, { uses_default_features: true }, { features: ["json"] },
    { features: ["json", "json"] }, { features: ["json", "zeroize", "std"] },
    { features: undefined }, { optional: null }, { uses_default_features: undefined },
  ]) {
    assert.deepEqual(inspect({ ...packaged, ...change }),
      ["reallyme-example archive dependency reallyme-peer changed its feature selection"]);
  }
  const substituted = { ...packaged, source: "registry+https://example.invalid/index" };
  assert.deepEqual(inspect(substituted),
    ["reallyme-example archive dependency reallyme-peer must resolve from crates.io"]);
  for (const edges of [[substituted, packaged], [packaged, substituted], [packaged, packaged]]) {
    assert.ok(inspect(...edges).includes("reallyme-example archive introduced dependency reallyme-peer"));
  }
});

test("Cargo updates a transitive compatible patch through unchanged published manifests", (t) => {
  const root = mkdtempSync(join(tmpdir(), "ssi-compatible-dependencies-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const vendor = join(root, "vendor");
  const consumer = join(root, "application");

  function writePackage(directory, name, version, dependencies = {}) {
    mkdirSync(join(directory, "src"), { recursive: true });
    const requirements = Object.entries(dependencies).map(([dependencyName, requirement]) =>
      `${dependencyName} = ${JSON.stringify(requirement)}`);
    writeFileSync(join(directory, "Cargo.toml"), [
      "[package]", `name = "${name}"`, `version = "${version}"`, 'edition = "2021"',
      "", "[dependencies]", ...requirements, "",
    ].join("\n"));
    writeFileSync(join(directory, "src", "lib.rs"), "");
  }

  function vendorRelease(name, version, dependencies) {
    const directory = join(vendor, `${name}-${version}`);
    writePackage(directory, name, version, dependencies);
    // The isolated directory source supplies a synthetic registry graph for Cargo.
    writeFileSync(join(directory, ".cargo-checksum.json"), '{"files":{},"package":null}');
  }

  function cargo(...args) {
    return execFileSync("cargo", [
      ...args, "--offline",
      "--config", 'source.crates-io.replace-with="compatibility-fixture"',
      "--config", `source.compatibility-fixture.directory=${JSON.stringify(vendor)}`,
    ], { cwd: consumer, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  }

  function resolvedVersions() {
    const metadata = JSON.parse(cargo("metadata", "--format-version", "1", "--locked"));
    return Object.fromEntries(metadata.packages.map(({ name, version }) => [name, version]));
  }

  writePackage(consumer, "application", "0.1.0", { "compat-ssi": "^0.8.4" });
  vendorRelease("compat-ssi", "0.8.4", { "compat-jose": "^0.8.1" });
  vendorRelease("compat-jose", "0.8.1", { "compat-crypto": "^0.5.2", "compat-wire": "^0.0.3" });
  vendorRelease("compat-crypto", "0.5.2");
  vendorRelease("compat-wire", "0.0.3");
  cargo("generate-lockfile");
  const reviewed = resolvedVersions();
  assert.equal(reviewed["compat-crypto"], "0.5.2");

  vendorRelease("compat-crypto", "0.5.3");
  vendorRelease("compat-crypto", "0.6.0");
  vendorRelease("compat-wire", "0.0.4");
  assert.deepEqual(resolvedVersions(), reviewed);
  cargo("update");
  assert.deepEqual(resolvedVersions(), { ...reviewed, "compat-crypto": "0.5.3" });

  rmSync(join(consumer, "Cargo.lock"));
  cargo("generate-lockfile");
  assert.deepEqual(resolvedVersions(), { ...reviewed, "compat-crypto": "0.5.3" });
});
