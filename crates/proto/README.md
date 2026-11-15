# reallyme-ssi-proto

Message-only Buffa bindings for SSI-owned, standards-level protobuf packages.

This crate owns all versioned SSI schemas under `proto` and their generated
Rust modules. Generated Rust is committed so downstream consumers can use a
reviewable, reproducible contract without running code generation during
ordinary builds.

The crate deliberately contains no product operation envelopes, domain
validation, provider selection, dispatch, runtime adapter, Connect dependency,
or generated Connect code. `reallyme-ssi-proto-codec` owns bounded validation
and generated-to-domain mappings for SSI messages. `reallyme/identity` owns the
product operation contract, operation codec, dispatch, and provider policy.

SSI does not declare a service contract. Protocol, wallet, service, and SDK
repositories may import these messages into separately generated service
schemas. Product bindings, FFI/JNI/Wasm adapters, Swift, Kotlin/Android, and
TypeScript packaging remain owned by `reallyme/identity`.

`identity.did.v1.DidDocument.context` carries string context IRIs. Inline
JSON-LD object contexts cannot be represented losslessly by that field and
must be preserved outside the generated message or rejected through the
bounded codec with a typed validation error.

## Generated-code security

SSI pins `reallyme-buffa` and `reallyme-buffa-types` to 0.1.2 under the
existing Rust aliases. Buf runs the matching local code and packaging plugins.
The committed bindings require no protobuf build script. SSI owns message
schemas. Service and SDK generators consuming these schemas remain external.

| Previous implementation | Protection in this release | Verification |
| --- | --- | --- |
| Generated subject-bundle serde rewrite for field defaults with `Drop` | Buffa emits field-level defaults and decodes directly into a cleanup owner. Owned ProtoJSON keeps canonical field names, legacy aliases, and duplicate-field rejection. Generated JSON retains its unknown-member tolerance; the bounded presentation JSON codec retains strict admission. | `credential_generated_tests` and `proto-codec` presentation round-trip tests |
| Manual bundle, opening, signature, and key cleanup | `zeroize_in` covers the subject bundle and its complete child graph. `GuardedBytes` delegates bounded binary and ProtoJSON decoding to Crypto's `SecretBytes` and implements Buffa's repeated-element integration. Crypto's `SecretString` owns guarded strings. Both JSON policies are explicitly selected. | Fragmented and failed decoding, redacted Debug, cloned ownership, numeric cleanup, duplicate wire fields, oneof switches, and repeated growth in `credential_generated_tests` |
| Ordinary generated views for the subject bundle and claim opening | `deny_view_json` and `borrowed_views_only_in` allow binary access from borrowed views. Materializing an owned value creates a separate cleanup owner. | Empty and populated view export rejection, eager validation, and wire/view-to-owned parity in `credential_generated_tests` |
| Generated DID rewrite for the imported Crypto JWK | Buf `extern_path` and `exclude_package` avoid duplicate type generation and invalid conversion implementations. The packaging step preserves the existing public module re-export. | `check-protos-fresh.sh`, `check-proto-contract.sh`, and the DID contract and codec tests |
| Explicit cleanup of credential, audit, EUDI PID, presentation, DID, and status data outside the guarded graph | Existing boundary owners and cleanup functions cover those families, including presentation map values and ordinary credential and status timestamps. Schema `debug_redact` annotations and codec/domain checks still apply. | `check_proto_zeroize_coverage.mjs`, the proto cleanup tests, and the bounded DID and presentation codec tests |

For untrusted guarded wire data, set a message-size ceiling, recursion limit,
and element-memory budget in `buffa::DecodeOptions`. Use
`reject_unknown_fields()` and decode the complete owned message or eager view
before domain validation. Guarded messages omit unknown-field storage. An
in-place merge with `clear_on_merge_error()` clears the destination on failure.
The signed-envelope decoder uses strict bounded decoding for the verification
key tree.

The guarded bundle graph has no maps or well-known types, so its generation
does not select sensitive WKT bindings. SSI does not expose dynamic reflection
snapshots or generate lazy views for the private messages. Applications own
the original wire bytes and serialized output, including backing bytes for
borrowed views. Input parsing scratch, transport buffers, and SDK copies
require cleanup at their respective boundaries.

Regenerate and verify the canonical artifacts from the repository root with:

```sh
cargo install reallyme-protoc-gen-buffa --version '=0.1.2' --locked
cargo install reallyme-protoc-gen-buffa-packaging --version '=0.1.2' --locked
sh scripts/generate-protos.sh
cargo fmt -p reallyme-ssi-proto
node scripts/check-proto-first-boundaries.mjs
node scripts/check_proto_zeroize_coverage.mjs
```

## License

Licensed under either the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
