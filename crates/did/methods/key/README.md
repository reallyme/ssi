# reallyme-did-method-key

ReallyMe did:key method support.

Provides the `did:key` method implementation for the ReallyMe DID stack. The composed DID API is available separately as `reallyme-did-api`.

Select the `native` or `wasm` feature for the intended Rust provider lane.
The default feature selects `native`; disable default features when selecting `wasm`.

Base58btc and canonical multicodec prefixes are provided by `reallyme-codec`.
The method retains its public-key allowlist, curve validation, and input-size
limit. Malformed or unregistered prefixes return `InvalidVarint`; registered
codecs outside the supported public-key profile return `UnsupportedMulticodec`.

Part of [ReallyMe SSI](https://github.com/reallyme/ssi). Licensed under
MIT OR Apache-2.0; see LICENSE-MIT and LICENSE-APACHE.
