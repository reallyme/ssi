# Repository Architecture

SSI owns protocol-neutral identity models, verification policy, and credential
and presentation envelopes.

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

SSI consumes these capabilities through their published facade and component API
packages. Domain crates do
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
not expose cargo features named `swift` or `kotlin`. Platform provider selection
belongs in the downstream Swift and Kotlin SDK packages.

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

`IdentityCoreErrorReason` defines SSI-owned failures. Public validation and
provider errors map exhaustively to that generated enum. Component failures
retain their generated Crypto, JOSE, COSE, or Codec reason in `UpstreamFailure`;
converting the enclosing error to `IdentityStackError` preserves that component's
domain and numeric reason. Conversion to `IdentityCoreErrorReason` deliberately
returns the SSI protocol interpretation. Trust decisions use that interpretation
to distinguish rejection from unsupported or unavailable verification.

Error wrappers carry fixed-size reason metadata, never backend text, raw inputs,
or identifying data. Reclassification uses `StackErrorSource` and preserves the
original component reason. Local enum mappings enumerate every variant so adding
a variant requires a mapping decision. The shared failure vectors assert schema
names, numeric reasons, domains, and wire bytes through Rust and Buf's independent
protobuf runtime.

External schemas are imported from exact upstream sources during generation.
They are not copied into this repository. The shared module inventory in
`scripts/proto-workspace.sh` resolves the external `me-id` schema alongside the
SSI-owned modules.

The same upstream did:me descriptor supplies both the public Rust
compatibility bindings and the guarded bindings. Strict decoders reject
unknown fields throughout the document. A relay can retain the complete
original frame in a guarded owner so forwarding preserves unknown fields
and their wire encodings.

The schemas under `crates/proto/native` define native SDK records, operation
signatures, error variants, constants, provider traits and callbacks.
The file options in `identity/native/v1/interface.proto` describe Rust
ownership, lifetime and visibility constraints. These options have no
network representation. Projections of existing wire messages reference
the original message and field numbers.
The descriptor exporter compiles this module separately from the public
wire schemas under `crates/proto/proto`. The native generator projects
borrowed fields and opaque runtime handles into Rust. A caller cannot
deserialize a verified handle from a wire message. The architecture check
compares each generated `*_api.rs` file with the current descriptors and
rejects missing, modified, or orphaned projections.

To change an operation, edit the owning schema, run
`scripts/generate-protos.sh` and update the private Rust implementation.
The generated entry point delegates to the corresponding `_impl` function.
Keep protocol validation, provider calls, and secret cleanup in those
implementations. The compiler checks their signatures against the generated
callers. Buf writes canonical projections under `crates/proto/native/generated`.
Each component ships its own copy under `src` so it builds outside this
workspace. Run `scripts/check-protos-fresh.sh` to verify both sets.

Trust-list XML field names, aliases and presence are defined in
`trust_list_input.proto`. The streaming parser checks resource and namespace
limits before projecting optional fields into private, guarded owners.
`mdoc_evidence.proto` defines the output-only model report compiled by the
mdoc example. Its fields describe the compiled production model.

Protocol adapters preserve the formats owned by the protocol. JOSE and COSE
envelopes, SD-JWT disclosures, ISO mdoc CBOR, W3C DID and Data Integrity JSON-LD,
OAuth and OpenID messages, ETSI registration JSON and trust-list XML, and
provider-specific formats keep their prescribed field names, encoding, and
signing inputs. The adapters validate those inputs with protocol-specific
limits and preserve original bytes wherever verification depends on them.
Bounded open-ended claims and extension values retain the types and semantics
of their originating format.
Open JSON fields share `identity.json.v1.JsonValue`. Codec validates the
original bytes before projection. The projection rejects duplicate member
names and integers outside the signed or unsigned 64-bit range. Explicit null
is distinct from an unset protobuf oneof. A lookup on an ambiguous name
returns no value, so callers must validate a constructed graph before relying
on the absence of a field.

did:jwk, did:web, EBSI document admission, and ION initial-state admission
decode through guarded JSON values. The domain owner starts before document or key validation, so failed
validation clears identifying object keys and values. Exact source bytes remain
the input to DID identifiers, document forwarding, and canonicalization checks.

When SSI owns a legacy encoding, its protobuf schema defines the record.
The generated bindings preserve existing JSON field names, nulls, and exact
integers. The contact CBOR adapter derives its field names, presence, octet
representation, and ordering from the protobuf descriptor. Registry signature
verification continues to use the original external bytes, and SSI's local
registration and DID projection digest inputs use schema-backed projections.
The did:me Data Integrity suite also uses generated payload and protected-header
records. Its compatibility serializer retains the signed two-element JSON array
and its verifier retains the suite's object-only, algorithm-only header policy.
The public mdoc JSON interface maps through generated guarded projections,
including namespace maps, raw byte arrays, validity records, status references,
issuance configuration, and presentation inputs. These compatibility projections
retain the existing JSON representation; ISO CBOR encoding and domain validation
remain in the mdoc implementation. Failed JSON and protobuf decoding drop guarded
field owners before returning an error.
The mdoc data-element projection also accumulates CBOR children in the generated
guarded JSON graph before creating a public JSON view. Unsupported later values
cannot discard earlier identifying content without cleanup. DID fragment output
and SD-JWT disclosure encoding count their generated JSON first and write into
an exactly sized wiping buffer. SIOP's generated JWK thumbprint record uses the
same encoder, and its comparison identifiers clear on drop. Temporary SD-JWT
digest identifiers are protected before duplicate and key-binding checks.
SD-JWT transformation and reconstruction retain
generated owners for incomplete trees; authenticated compatibility views acquire
their cleanup owner before temporal, holder-binding, or disclosure validation.
The complete legacy Merkle key-binding payload is schema-backed and flattens the
shared extension while retaining the configured JSON map ordering.
The two ReallyMe JWT credential profiles derive their JSON claims from
generated, wiping messages. The historical signed-credential CBOR map uses
the protobuf descriptor for its field names.
SD-JWT key-binding claims, confirmation wrappers, and array digest
placeholders use generated projections that preserve the existing wire
bytes. The expected field order follows the protocol adapter's JSON map
configuration. OAuth, SIOP, and SD-JWT use the same generated projection
for the canonical RFC 7638 thumbprint input. The Google Wallet delivery
record and JWT wrapper also use generated projections. The caller's
embedded payload remains JSON.
SSI's SD-JWT artifact, disclosure metadata, and public disclosure records use
generated guarded records with their established JSON member order and explicit optional nulls. Domain
records are constructed after all nested records have decoded successfully.
SIOP ID-token claims and subject keys decode into generated guarded messages
before the public domain records are constructed. The audience adapter retains
the legacy string-or-array format and guards each decoded string immediately.
Token Status List JWT claims and the certificate-backed protected header use
generated guarded projections. The header adapter admits objects with only
the profile's algorithm, type, and certificate chain fields. Certificate bytes
stay in wiping owners throughout parsing and trust resolution.
Public-key temporaries in status, SIOP, EUDI registration, and web verification
use the shared protected JWK owner. SD-JWT issuance confirmation keys use that
owner as well, including explicit cleanup and rejected issuance. Claim-key
admission uses a guarded protobuf record and adapts directly to the shared
cryptographic owner without an intermediate JSON serialization.
Compressed and decoded status buffers retain wiping owners until verified
results take ownership. Bounded compression and decompression allocations avoid
releasing earlier status bytes during buffer growth.
PKCE challenge, PAR request and response, authorization extension maps, and
client-attestation authentication records use generated guarded JSON
projections. The adapter preserves case-sensitive method labels, optional
field omission, and lexicographically ordered authorization extension keys.
Client-attestation challenge responses also decode through a generated guarded
record while retaining the draft's tolerance for additional response members.
DPoP and client-attestation PoP claims use generated guarded messages,
including the issuer-aware client-attestation signing projection.
Authorization-server metadata decodes through generated guarded messages,
retaining optional-list presence and existing grant-label admission. Metadata
validation and deployment address policy remain in the OAuth adapter. The
client-attestation, SIOP, and web delivery header projections are generated.
DPoP headers and client-attestation key-binding claims also use generated
records. JWK extensions retain full-width integers and member order in
`JsonValue`. Guarded containers own nested arrays and object names during
partial decoding. The OAuth schemas define the protocol member names. Attested key validation starts with its wiping
owner installed, including when a key or thumbprint is rejected.
JAdES header members, certificate lists, and digest references also decode
under generated owners. A structural profile check retains parameter limits,
duplicate detection, and unsupported-directive rejection. WRPRC type and
certificate-presence checks use a separate generated projection so they do
not impose new admission rules on unrelated JOSE members. Signature validation
continues to use the exact received protected header.
The legacy JWT verifier returns guarded claims and credential bytes. JSON
admission uses generated wiping owners, and SSI protects its own input,
output, and intermediate buffers. Local validation and packaged consumer
builds use published `serde_json`. The parser's internal allocations follow
its upstream ownership behavior; SSI does not guarantee cleanup of those
third-party allocations. See [JSON memory ownership](CRATES_RELEASE.md#json-memory-ownership)
for the scope of the cleanup guarantee.
Credential signing reads the generated credential and audit messages through
an explicit DAG-CBOR adapter because the established signing preimage uses
native CBOR bytes, integer timestamps, and protocol labels.

## Architecture checks

```sh
node scripts/check-architecture-boundaries.mjs
node --test scripts/architecture/tests/*.test.mjs
```

The gate checks dependency ownership, schema and generated module ownership,
production serialization, and error mappings. `--json` reports paths, symbols,
rules, and fixed reasons. The host-only syntax inspector parses source without
executing project macros or build scripts. Compiler checks still enforce match
exhaustiveness, and conformance vectors exercise the actual wire boundaries.

Register schema value fields in
[`contracts/architecture/fields.json`](../contracts/architecture/fields.json).
[`contracts/architecture/records.json`](../contracts/architecture/records.json)
binds each permitted boundary or approved departure to its exact source,
fingerprint, owner, and review date. Pending, deferred, expired, or changed
records fail the gate. A new departure needs an explicit decision and exact
scope before approval.

## Verification Data

- `vectors/` owns reusable cross-crate and cross-language vectors.
- SSI owns the requirement mappings and the generator that produces a clean,
  commit-stamped evidence bundle for attachment to the corresponding release.
- OIDF certification orchestration is outside the SSI implementation.

## Static Resources

Applications can obtain JSON-LD contexts from their canonical publication
URLs. The source archive excludes locally pinned copies pending verification
of their exact upstream revisions and redistribution notices.
