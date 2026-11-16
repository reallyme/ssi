# Repository Architecture

This repository owns protocol-neutral self-sovereign identity core behavior.
Its consumers include the OpenID protocol repositories, wallet, the public
identity SDK, services, conformance tooling, and other internal identity
infrastructure.

## Ownership Boundaries

- `crates/ssi` owns the composed Rust facade with Cargo package name
  `reallyme-ssi`. The facade is source-only (`publish = false`); selected
  component crates are published independently. The workspace root is virtual.
- `crates/credential` owns canonical credential semantics. Representation and
  transport envelopes such as SD-JWT, mdoc, JWT-VC, and Data Integrity remain
  under `crates/envelopes`.
- `crates/presentation` owns validation, policy, APIs, and implementations.
  `crates/proto` owns presentation wire and data-model messages, while
  `crates/proto-codec` owns their authored validation and conversion; these
  layers are deliberately separate.
  Cargo package names use the `vp` vocabulary for verifiable-presentation APIs.
  Directory names use `presentation` for the broader ownership boundary.
  Package names are dependency identities subject to API compatibility policy.
- `crates/trust` owns trust implementations. `crates/trust/wasm` is an
  internal implementation adapter, not a public SDK binding.
- `crates/trust/jades` owns reusable ETSI TS 119 182-1 JAdES Baseline policy
  over an already authenticated compact-JWS result. JOSE implementations own
  envelope parsing and cryptographic verification; consuming applications
  retain document-profile rules such as TS 119 602 signer-subject matching.
- `crates/oauth` owns reusable OAuth substrate only. OpenID4VCI and OpenID4VP
  endpoint flows, sessions, and state machines stay in their protocol
  repositories.
- Services consume this repository; service and product business logic do not
  live here.

## Dependency and Protocol Boundaries

SSI owns protocol-neutral identity semantics. Focused lower-level ReallyMe
packages own cryptographic and serialization mechanics:

| Capability | Owner |
| --- | --- |
| Cryptographic algorithms, keys, randomness, and primitive verification | [`reallyme/crypto`](https://github.com/reallyme/crypto) |
| JSON Web Signature, Encryption, Key, and Token mechanics | [`reallyme/jose`](https://github.com/reallyme/jose) |
| COSE structures and COSE key mechanics | [`reallyme/cose`](https://github.com/reallyme/cose) |
| Bounded binary and text codecs | [`reallyme/codec`](https://github.com/reallyme/codec) |

SSI consumes these capabilities through their public facades. Domain crates do
not select primitive cryptographic or encoding backends directly. Narrow parser
or adapter dependencies remain confined to their owning crate and are enforced
by `scripts/check-shared-dependency-boundaries.mjs`.

`crates/oauth` owns reusable OAuth substrate such as PAR, DPoP, PKCE,
authorization-server metadata, and attestation client authentication.
OpenID4VCI and OpenID4VP repositories own endpoint orchestration, HTTP
transport, session state, nonce persistence, and protocol conformance.

Disclosure policy may determine that a derived claim is required, but SSI does
not select a zero-knowledge proof system, build witnesses, prove statements, or
verify protocol-specific proofs. Those capabilities are composed above this
repository, so SSI has no dependency on `reallyme/zk`.

## Public Rust Surface

`reallyme-ssi` is the composed Rust facade. It exposes stable modules including
`reallyme_ssi::credential::api`, `reallyme_ssi::delivery`,
`reallyme_ssi::trust`, and generated-protobuf surfaces under the SSI facade.
The facade is source-only (`publish = false`). The component packages required
by ReallyMe Identity are published independently.

## Runtime and Provider Policy

Rust identity crates expose only `native` and `wasm` backend lanes. They must
not expose cargo features named `swift` or `kotlin`; platform provider selection
belongs to `reallyme/identity`.

Some package manifests also contain narrowly scoped composition switches. They
are not runtime/provider lanes and must not be used to infer security
capability at run time:

| Feature family | Purpose and support boundary |
| --- | --- |
| `proto`, `generated`, `credential-proto` | Compile generated message surfaces and their validated codecs. These are serialization composition switches, not providers. |
| `jwt`, `ietf-sd-jwt` | Select optional public credential envelope adapters in the VC facade. They do not select a cryptographic backend. |
| `credential-crypto`, `dispatch-signatures`, `jwt-vc-crypto`, `mdoc-crypto`, `sd-jwt-crypto` | Private dependency groupings enabled by `native` or `wasm`. Applications must select a lane rather than enabling these implementation features directly. |
| `xmlsec-ffi` | Native-only build plumbing for the pinned XMLSec verifier. It is enabled by the reviewed native trust composition and is not a portable provider choice. |
| `conformance-vectors`, `reference-tests` | Test/vector construction only. No production policy or provider decision may depend on either feature. |

New provider behavior must be reachable through `native` or `wasm`; new
composition switches require an explicit boundary description here and a
release-readiness review. In particular, a feature must never change an
operation from verified to unverified or silently enable fallback behavior.

Unsupported providers fail closed with a typed error. There is no silent
provider fallback. The `crates/envelopes/mdoc` implementation owns
construction and verification of issuer-signed mdoc documents plus ISO/IEC
18013-5 DeviceResponse and DeviceAuth verification. OpenID handover and
transport state remain in the protocol repositories.

A composed application embeds one ReallyMe Rust binary or Wasm module. Handles
and state do not cross independent Wasm instances. Final FFI, JNI, Swift,
Kotlin, TypeScript, native, and composed Wasm packaging belongs to
`reallyme/identity`.

## Protobuf Ownership

```yaml
repository: ssi
proto_layout: canonical
proto_root: crates/proto
canonical_proto_crate: crates/proto
codec_crate: crates/proto-codec
```

Every SSI-owned schema lives below `crates/proto/proto`. The canonical
`crates/proto` package owns all standards-level generated modules. The product
operation contract is owned by `reallyme/identity` and imports these neutral
messages without creating a reverse dependency. Compatibility packages named
`crates/proto-*` are forbidden except for the authored `crates/proto-codec`
validation and conversion boundary. The repository has no root `protos/`
mirror.

This shape gives the multi-domain repository one auditable schema root and one
generated-code owner. `crates/proto-codec` owns shared validation and conversion
between canonical messages and SSI domain types. Crate-local compatibility
adapters use generated projections for their existing public Serde formats and
canonical digest inputs.

External schemas are imported from exact upstream sources during generation.
They are not copied into this repository. The shared module inventory in
`scripts/proto-workspace.sh` resolves the external `me-id` schema alongside the
SSI-owned modules.

The same upstream did:me descriptor supplies both the public Rust
compatibility bindings and the guarded bindings. Strict decoders reject
unknown fields throughout the document. A relay can retain the complete
original frame in a guarded owner so forwarding preserves unknown fields
and their wire encodings.

Protocol adapters preserve the formats owned by the protocol. JOSE and COSE
envelopes, SD-JWT disclosures, ISO mdoc CBOR, W3C DID and Data Integrity JSON-LD,
OAuth and OpenID messages, ETSI registration JSON and trust-list XML, and
provider-specific formats keep their prescribed field names, encoding, and
signing inputs. The adapters validate those inputs with protocol-specific
limits and preserve original bytes wherever verification depends on them.
Bounded open-ended claims and extension values retain the types and semantics
of their originating format.

When SSI owns a legacy encoding, its protobuf schema defines the record.
The generated bindings preserve existing JSON field names, nulls, and exact
integers. The contact CBOR adapter derives its field names, presence, octet
representation, and ordering from the protobuf descriptor. Registry signature
verification continues to use the original external bytes, and SSI's local
registration and DID projection digest inputs use schema-backed projections.
The two ReallyMe JWT credential profiles derive their JSON claims from
generated, wiping messages. The historical signed-credential CBOR map uses
the protobuf descriptor for its field names.
The legacy JWT verifier returns guarded claims and credential bytes. The SSI
workspace pins a patch to serde_json 1.0.154 that wipes deserializer scratch
on reuse, growth, and drop. This also covers parsing by JOSE in the workspace
dependency graph. Cargo resolves registry dependencies at the root of each
consumer workspace, so a downstream registry build needs the scratch fix in
its own resolved JSON parser.
Run `scripts/generate-serde-json-vendor.sh --check` to compare the checked-in
dependency with the patch applied to the checksum-pinned crates.io source.
Credential signing reads the generated credential and audit messages through
an explicit DAG-CBOR adapter because the established signing preimage uses
native CBOR bytes, integer timestamps, and protocol labels.

## Downstream SDK Ownership

The `reallyme/identity` repository owns public FFI, JNI, Swift, Kotlin,
Android, TypeScript, and composed Wasm bindings and packages, along with
application-developer examples and cross-language generated sources. Those
surfaces must not be added under root `bindings/`, `gen/`, `packages/`, or
`examples/` directories here.

## Verification Data

- `vectors/` owns reusable cross-crate and cross-language vectors.
- SSI owns the requirement mappings and the generator that produces a clean,
  commit-stamped evidence bundle for attachment to the corresponding release.
- OIDF certification orchestration remains outside this repository in
  `reallyme/identity-conformance`.

## Static Resources

`contexts/` owns repository-wide JSON-LD contexts. These are data resources,
not Rust crates, and therefore do not live beneath `crates/`.
