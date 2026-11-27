# Architecture syntax inspector

This private host tool emits Rust and Cargo syntax facts for SSI's architecture
checks. It belongs to a standalone Cargo workspace so parser dependencies and CI
metadata models cannot enter the identity runtime or published package graph.
Dependencies are pinned in its own manifest and lockfile.

Run the regression suite through the Node entrypoint:

```sh
node --test scripts/architecture/tests/*.test.mjs
cargo fmt --manifest-path scripts/architecture/inspector/Cargo.toml --check
cargo clippy --locked --manifest-path scripts/architecture/inspector/Cargo.toml --all-targets --all-features -- -D warnings
```

The tool reads a bounded JSON input on standard input and emits facts on standard
output. Source tokens stay inside the analysis process for fingerprinting; user
diagnostics contain fixed reasons and input ordinals. Parsing failures fail closed.
It does not execute code, macro expansions, or build scripts from the inspected
project. Building the inspector uses its own pinned host dependency graph.
See [Architecture verification and decisions](../../../docs/ARCHITECTURE_CHECKS.md)
for policy and the decision register.
