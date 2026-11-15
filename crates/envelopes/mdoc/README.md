# reallyme-mdoc

**ISO/IEC 18013-5 mdoc issuance, presentation, and verification**

`reallyme-mdoc` implements the protocol-neutral mdoc format layer: typed
issuer-signed documents, bounded CBOR processing, Mobile Security Object
validation, COSE issuer authentication, device authentication, selective
presentation, and DeviceResponse verification.

> Building an issuer, verifier, or wallet? Start with
> [`reallyme-identity`](https://crates.io/crates/reallyme-identity). Use this
> crate directly when integrating the ISO mdoc format layer.

## Scope

| This crate provides | The protocol or wallet layer provides |
| --- | --- |
| IssuerSigned and DeviceResponse models | OpenID4VP handover construction |
| Bounded ISO CBOR encoding and decoding | Digital Credentials API transport |
| COSE issuer and device authentication | Wallet consent and storage |
| Issuance, presentation, and verification entry points | Platform SDK bindings |

## Install

```toml
[dependencies]
reallyme-mdoc = "0.7.1"
```

The default `native` feature enables the native cryptographic provider. Use
`default-features = false` with `wasm` for WebAssembly. `mdoc-crypto` is an
internal dependency grouping enabled by those reviewed lanes; applications
must not select it as an independent provider policy.

## Received bytes and edition policy

Decoded `IssuerSignedItemBytes` retain the complete received tag-24 item,
including both wrapper headers. Verification hashes `encoded_cbor()` exactly;
it never reconstructs received digest input from `bstr`. IssuerSigned and
DeviceResponse forwarding preserve those item bytes and embedded issuerAuth
bytes. `from_received_cbor()` accepts a bounded complete item; `new_tag24()`
constructs a new preferred wrapper. Editing the public `tag`/`bstr` projection
of a received item makes it inconsistent and verification rejects it.

Existing verification entry points use `MdocValidationProfile::Iso18013_5_2021`.
Call `validate_x5chain_issuer_auth_with_profile()` or
`verify_issuer_signed_mdoc_with_x5chain_and_profile()` with
`MdocValidationProfile::Edition2Draft` to select draft MSO interpretation.
The raw-key equivalent is `verify_issuer_signed_mdoc_with_profile()`.
`verify_mdoc_device_response_with_profile()` and
`verify_mdoc_device_response_with_x5chain_and_profile()` also apply that explicit
policy to the DeviceResponse version while retaining device authentication.
The draft accepts bounded unknown text-keyed RFU members in the MSO map and
numeric future minor versions under major version 1. Known fields remain
mandatory and typed; duplicate keys, unknown major versions, malformed values,
and resource-limit violations reject. Other maps retain their existing schemas.
Draft issuer items must also satisfy preferred serialization, including the
embedded item. The original authenticated MSO remains available through
`VerifiedMdoc::signed_mso_cbor()` and the issuer-auth receipt payload, so unknown
RFU data is not silently rewritten or used as a known field.

Trust resolvers return `MdocCertificatePathValidation` with a
`Zeroizing<Vec<u8>>` public key. That result and `ValidatedX5ChainIssuerAuth`
implement `ZeroizeOnDrop`, covering key, certificate, payload and validity-window
ownership. The shared COSE verifier receives the key by move and returns protected
certificate owners. No diagnostic formatting is provided for these owners.

The COSE 0.3 integration requires Rust 1.100. Application-specific ISO/AAMVA
profiles, certificate trust, revocation and conditional service policy remain
with the caller.

## License

Licensed under either the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
