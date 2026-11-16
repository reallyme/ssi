# reallyme-ssi-proto-codec

`reallyme-ssi-proto-codec` provides bounded validation, zeroizing ownership,
and domain conversions for SSI protobuf messages used by ReallyMe Identity.

The package sits between generated wire messages and strongly typed domain
models. It rejects malformed, oversized, and semantically invalid inputs at the
serialization boundary. Application developers should normally depend on
[`reallyme-identity`](https://crates.io/crates/reallyme-identity) instead of
using this support crate directly.

## Forward received protobuf

Use `forwarding::retain_presentation`, `retain_credential_envelope`, or
`retain_status_list` when forwarding an unchanged binary message. The same
functions are available under `reallyme_ssi::delivery::protobuf`. They validate
wire framing with an eager Buffa view and retain the original bytes in a
zeroizing owner. Pass `as_bytes()` to the transport while that owner is alive
to preserve unknown fields, ordering, and original encodings.

Credential and status forwarders supply the byte limit of their transport.
The presentation forwarder uses the presentation codec's size limits.
Callers own the input buffer and any buffers the sending transport copies.
Apply the destination protocol's strict decode and verification policy
before using the payload as authenticated data.

## License

Licensed under either the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
