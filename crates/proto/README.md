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

SSI uses ReallyMe Buffa 0.1.2 for Rust bindings and both generation tools.
The holder-private subject bundle, its claim openings, and their signature
and key-reference children use generated recursive cleanup. Guarded bytes
reuse Crypto's bounded field decoder and ProtoJSON policies. The SSI byte
type supplies element integration for repeated bytes. Clone gives each
copy its own wiping allocation. The generator supplies field-level JSON
defaults and preserves the owned ProtoJSON contract.

Subject bundles and claim openings expose borrowed views with JSON export
disabled. Applications own and clear the backing wire bytes. When accepting
untrusted subject-bundle wire data, use bounded `buffa::DecodeOptions` with
`reject_unknown_fields()` and decode the complete owned message before
passing it into the domain conversion. Guarded messages omit unknown-field
storage. Other SSI messages retain their existing unknown-field storage.

Schema-owned `debug_redact` annotations, explicit cleanup owners for
other message families, and domain validation remain in force. The
Crypto boundary synchronization preserves the single owner of imported
Crypto types. The credential binding tests cover fragmented input, strict
unknown-field rejection, clone and clear, owned ProtoJSON, and view-export
rejection.

Regenerate and verify the canonical artifacts from the repository root with:

```sh
sh scripts/generate-protos.sh
cargo fmt -p reallyme-ssi-proto
node scripts/check-proto-first-boundaries.mjs
node scripts/check_proto_zeroize_coverage.mjs
```

## License

Licensed under either the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
