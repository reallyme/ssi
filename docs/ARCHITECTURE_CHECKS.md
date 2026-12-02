# Architecture verification

Architecture checks enforce the ownership rules in [Architecture](ARCHITECTURE.md).
Run the complete gate with:

```sh
node scripts/check-architecture-boundaries.mjs
node --test scripts/architecture/tests/*.test.mjs
```

`--json` produces deterministic findings suitable for review tooling. Findings
contain repository paths, symbols, rule names, and fixed reasons, never source
literals. Any unresolved finding makes the command fail. The dependency,
proto-first, and error-mapping entrypoints run the corresponding parts of the
same analysis in CI.

The host-only syntax inspector uses pinned `syn` and `toml_edit` parsers. It
does not execute project macros or build scripts. Cargo workspace inheritance,
renamed packages, target tables, nested Rust imports, aliases, qualified paths,
and macro token paths are inspected. Unknown external dependencies fail closed;
external parsers and native backends require exact owner records. `foreign-types`
has no permitted owner. Root error versions remain workspace-owned.
Published shared facade and component API packages are identified by exact name;
there is no unrestricted shared-package namespace exemption.

Production Serde derives, trait implementations, JSON construction and
serialization, and macro definitions are inventoried across authored Rust.
Generated files are covered by generation freshness checks. Test-only modules
are identified from `cfg` and module/include edges, rather than a test-looking
filename. Macro definitions require their own records because expanding
arbitrary macros would execute project code. The inspector's private metadata
models are confined to its exact host-tool directory.

Compiled protobuf descriptors determine every owned package and nested message.
Each package needs its generated module in the canonical owner; private key
bindings remain private to the keys crate. New or changed string fields need an
exact entry in `contracts/architecture/fields.json`. The entry distinguishes
caller text and external extensible vocabularies from closed values. Closed
values fail until represented by a schema value contract. Existing shared value
fields are checked against their exact enum or shared algorithm-identifier
message; putting an unused enum beside a string field does not satisfy the rule.
Shared enum names have one declaration owner.

Owned error mappings cannot contain wildcard or binding catch-all patterns.
The required public error types must retain their protobuf-reason conversions,
including both trust API owners. These checks use syntax nodes, not brace counting
or text matches. Rust compilation still supplies the final exhaustiveness check.

## Records and approvals

[`contracts/architecture/records.json`](../contracts/architecture/records.json)
is the register. Records identify an exact rule, source path, symbol, dependency
table and target where applicable, and a SHA-256 fingerprint. Stale, duplicate,
changed, incomplete, and expired records fail the gate. An owner and review date
are mandatory. No directory-wide exception or implicit approval is supported.

The register distinguishes four states:

| State | Meaning | Gate result |
| --- | --- | --- |
| `policy-binding` | An adapter or parser boundary permitted by the normative architecture; evidence identifies that policy. | Passes only for the recorded source. |
| `approved` | A departure from the architecture with an identified approver, decision date, rationale, and decision record. | Passes only for its exact scope and review period. |
| `pending` | Existing code needs migration or an architectural decision. | Fails. |
| `deferred` | Migration has been postponed; postponement does not approve the architecture. | Fails. |

Existing source does not imply architectural approval. Pending and deferred
records remain failures. Exact source fingerprints prevent an adapter from
expanding its scope without review. Policy bindings describe ordinary
conformance and cannot approve a departure from the architecture.

The regression suite covers rejected dependency aliases and table forms,
qualified and macro references, comments, lexical aliases, test-only boundaries,
hand-built compact JWS, owned catch-alls, missing generated packages, enum
rollbacks and duplication, changed string fields, malformed syntax, excessive
nesting, and record lifecycle errors. Static inspection detects recognizable
construction patterns; it is not a proof that arbitrary code cannot implement a
codec. Compiler checks, conformance vectors, dependency review, and human review
remain necessary.
