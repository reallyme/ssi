# reallyme-ssi-proto

Message-only Buffa bindings for SSI-owned, standards-level protobuf packages.

This crate owns the versioned SSI schemas under `proto` and the public
generated Rust modules. The keys crate owns the private KeySetExport bindings.
Generated Rust is committed so builds can use reproducible bindings directly.

The crate deliberately contains no product operation envelopes, domain
validation, provider selection, dispatch, runtime adapter, Connect dependency,
or generated Connect code. `reallyme-ssi-proto-codec` owns bounded validation
and generated-to-domain mappings for SSI messages. `reallyme/identity` owns the
product operation contract, operation codec, dispatch, and provider policy.

SSI does not declare a service contract. Protocol, wallet, service, and SDK
repositories may import these messages into separately generated service
schemas. Product bindings, FFI/JNI/Wasm adapters, Swift, Kotlin/Android, and
TypeScript packaging remain owned by `reallyme/identity`.

`upstream_failure` retains generated component reasons as fixed-size metadata.
Its stack-envelope conversion preserves the Crypto, JOSE, COSE, or Codec domain
and reason number. SSI protocol wrappers retain a separate
`IdentityCoreErrorReason` interpretation; converting to that enum intentionally
selects the protocol view. `StackErrorSource` propagates component ownership
through wrappers without allocating diagnostic strings or storing inputs.

`identity.did.v1.DidDocument.context` carries string context IRIs. Inline
JSON-LD object contexts cannot be represented losslessly by that field and
must be preserved outside the generated message or rejected through the
bounded codec with a typed validation error.

## Schema layout and numbering

`identity.credential.v1` separates claim definitions, the credential envelope,
private claim openings, and the signed transport. `identity.presentation.v1`
owns the presentation envelopes and verification reports.
`identity.trust.v1` owns trust decisions, policies, and evidence receipts.
Legacy JSON projections live in their owning domain's `legacy.v1` package.

Field numbers belong to each message. Keep published field numbers and enum
IDs stable, and reserve the names and numbers of retired fields. The
`IdentityCoreErrorReason` enum is ordered by assigned ID to make the ranges
easy to find. The IDs have the same meaning across language bindings.

## Generated-code security

SSI requires `reallyme-buffa` and `reallyme-buffa-types` 0.1.7 or a compatible
patch under the existing Rust aliases. Buf runs the matching local code and
packaging plugins.
The committed bindings require no protobuf build script. SSI owns message
schemas. Service and SDK generators consuming these schemas remain external.

Use `generated::json::JsonValue` for open fields such as issuer-defined claims,
DID service endpoints and JWK extensions. Use a protocol message when the
field structure is known. The schema lives in `identity/json/v1/value.proto`.

Decode untrusted JSON from its original bytes with Codec before projecting
the result into SSI. An intermediate map can hide duplicate names. Codec
retains number text. SSI distinguishes signed and unsigned 64-bit integers
from finite binary64 values and rejects overflowing integer tokens during
projection. Preserve the original signed bytes for signature verification.

Protobuf callers can construct states that JSON cannot express. Validate
caller-built values with `is_well_formed` and the protocol's resource limits
before use. Even with larger caller limits, the check enforces 64 levels of
nesting, 1,048,576 nodes, 65,536 entries per container and 16 MiB of UTF-8
across all object names and string values. These checks apply to the decoded
graph. Limit the encoded input separately before decoding.

Missing oneofs, false null markers, non-finite values and duplicate
members fail serialization. Name-based lookups return no value for ambiguous
names. The Serde bridge borrows strings and members from guarded storage.

| Previous implementation | Protection in this release | Verification |
| --- | --- | --- |
| Generated subject-bundle serde rewrite for field defaults with `Drop` | Buffa emits field-level defaults and decodes directly into a cleanup owner. Owned ProtoJSON keeps canonical field names, legacy aliases, and duplicate-field rejection. Generated JSON retains its unknown-member tolerance; the bounded presentation JSON codec retains strict admission. | `credential_generated_tests` and `proto-codec` presentation round-trip tests |
| Manual bundle, opening, signature, and key cleanup | `zeroize_in` covers the subject bundle and its complete child graph. `GuardedBytes` delegates bounded binary and ProtoJSON decoding to Crypto's `SecretBytes` and implements Buffa's repeated-element integration. Crypto's `SecretString` owns guarded strings. Both JSON policies are explicitly selected. | Fragmented and failed decoding, redacted Debug, cloned ownership, numeric cleanup, duplicate wire fields, oneof switches, and repeated growth in `credential_generated_tests` |
| Ordinary generated views for the subject bundle and claim opening | `deny_view_json` and `borrowed_views_only_in` allow binary access from borrowed views. Materializing an owned value creates a separate cleanup owner. | Empty and populated view export rejection, eager validation, and wire/view-to-owned parity in `credential_generated_tests` |
| Generated DID rewrite for the imported Crypto JWK | Buf `extern_path` and `exclude_package` avoid duplicate type generation and invalid conversion implementations. The packaging step preserves the existing public module re-export. | `check-protos-fresh.sh`, `check-proto-contract.sh`, and the DID contract and codec tests |
| Explicit credential, audit, EUDI and status cleanup | Generated owners clear these message graphs from the start of binary and ProtoJSON decoding. Credential and status use the sensitive `google.protobuf.Timestamp` representation with the same wire format. The explicit cleanup functions delegate to the generated implementations. | `guarded_fields_wire_tests` and `check_proto_zeroize_coverage.mjs` |
| DID document projection | The imported did:me descriptor generates guarded messages and borrowed views. Verification uses strict decoding. A guarded owned view retains the exact bytes for opaque forwarding. | DID contract and codec tests |

The method-neutral DID messages, imported did:me messages, and core snapshots
all use generated wiping owners. Identifying text uses `GuardedJsonString` and
certificate, proof, and canonical-core octets use `GuardedBytes`. Construct
these fields with `Into` and borrow them with `AsRef`; transferring data into
a legacy domain model requires that model's wiping owner. The did:me JSON
adapter uses its guarded compatibility schema, preserving the established
field order, required members, and absence rules.

For untrusted guarded wire data, set a message-size ceiling, recursion limit,
and element-memory budget in `buffa::DecodeOptions`. Use
`reject_unknown_fields()` and decode the complete owned message or eager view
before domain validation. Guarded messages omit unknown-field storage, so
re-encoding a decoded message emits only the fields in its schema. Forwarders
that need the original bytes should retain them in a wiping transport owner.
An in-place merge with `clear_on_merge_error()` clears the destination on failure.
The signed-envelope decoder uses strict bounded decoding for the verification
key tree.

SSI does not expose dynamic reflection snapshots or generate lazy views for
the private messages. Applications own
the original wire bytes and serialized output, including backing bytes for
borrowed views. Input parsing scratch, transport buffers, and SDK copies
require cleanup at their respective boundaries.

The keys crate uses a private guarded `KeySetExport` message with two
string-to-string maps. The bounded keys API preserves ordered keys and always
emits the two map objects, including when they are empty. The generated
presentation graph takes ownership during decoding. Its proof-input map emits
keys in ascending order in both wire encodings.
`SignedCredentialTransport` owns the exact signing payload, encoded verification
key, and signature in guarded bytes. Existing VC-JWT claims continue to carry
the historical CBOR map. The legacy CBOR signing projection reads
`CredentialEnvelope` fields and preserves the established labels and date
representation. Presentation JSON uses generated field admission alongside
shape, duplicate, and resource checks, then validates profile combinations.

Regenerate and verify the canonical artifacts from the repository root with:

```sh
cargo install reallyme-protoc-gen-buffa --version '=0.1.7' --locked
cargo install reallyme-protoc-gen-buffa-packaging --version '=0.1.7' --locked
sh scripts/generate-protos.sh
cargo fmt -p reallyme-ssi-proto
node scripts/check-proto-first-boundaries.mjs
node scripts/check_proto_zeroize_coverage.mjs
```

## License

Licensed under either the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.

## Shared value sets and receipt ownership

`identity.credential.v1.DisclosureMode` is shared by claims and presentations.
Generated consumers import it from the credential package; the presentation
package no longer defines a separate disclosure enum. Existing numeric values
and presentation protobuf bytes remain unchanged. Rust claims and presentation
facades re-export the same generated type. Its direct Serde representation is
ProtoJSON; the legacy policy adapter retains its original labels.

Legacy diagnostic, revocation, and disclosure-policy fields retain their original
string wire types and field numbers. The schema's `legacy_enum_domain` option
binds each closed string vocabulary to an enum; `legacy_json_name` declares its
exact spelling. Algorithm labels additionally reference the shared
`CryptoAlgorithmIdentifier`, so their meaning is available to generated SDKs.
Generated adapters retain existing JSON labels, Serde unit-variant ordinals,
and the 64-entry algorithm-list limit. Existing protobuf records need no field
migration.

The compatibility trust API re-exports the validated public trust receipt types.
Their single adapter enforces receipt semantics, fixed fingerprint sizes,
collection bounds, and deterministic unknown-value rejection. Verification
provenance is defined in `identity.audit.v1`; conversions validate required
records, identifiers, resource limits, and time ordering. Generated text owners
and native provenance owners clear their contents on drop.
