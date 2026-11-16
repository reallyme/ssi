# reallyme-did-method-jwk

ReallyMe did:jwk method support.

Provides the `did:jwk` method implementation for the ReallyMe DID stack. The composed DID API is available separately as `reallyme-did-api`.

Select the `native` or `wasm` feature for the intended Rust provider lane.
The default feature selects `native`; disable default features when selecting `wasm`.

Parsed identifiers own and wipe their decoded JSON keys and values on drop.
Borrow the public JWK through `identifier.jwk`; each cloned identifier owns an
independent wiping copy. Diagnostics redact the identifying document. Callers
own cleanup of public DID strings returned by generation helpers.

Part of [ReallyMe SSI](https://github.com/reallyme/ssi). Licensed under
MIT OR Apache-2.0; see LICENSE-MIT and LICENSE-APACHE.
