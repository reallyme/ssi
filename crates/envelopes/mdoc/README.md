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
reallyme-mdoc = "0.10.0"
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
embedded item. Both editions require minimum argument widths for major types
0–5; the 2021 policy additionally permits wider tag and float representations.
The original authenticated MSO remains available through
`VerifiedMdoc::signed_mso_cbor()` and the issuer-auth receipt payload, so unknown
RFU data is not silently rewritten or used as a known field.

Trust resolvers return `MdocCertificatePathValidation` with a
`Zeroizing<Vec<u8>>` public key. That result and `ValidatedX5ChainIssuerAuth`
implement `ZeroizeOnDrop`, covering key, certificate, payload and validity-window
ownership. The shared COSE verifier receives the key by move and returns protected
certificate owners. No diagnostic formatting is provided for these owners.

For explicit ES256/P-256, ES384/P-384, and ES512/P-521 issuer selection, use
`validate_x5chain_issuer_auth_with_policy()` or the complete document API
`verify_issuer_signed_mdoc_with_x5chain_policy()`. Their suite allowlist,
certificate-path result, and authentication receipt are Buffa-generated types
with generated cleanup guards. The allowlist must be nonempty and contain
distinct, known suites. SSI checks the returned suite and exact public-key
bytes against the original certificate's named curve before accepting the
signature. Fully specified ESP registrations are distinct and reject.
These APIs apply the selected ISO container and MSO profile, including untagged
Sign1 and edition-specific certificate-header placement, then retain the original
authenticated payload. Existing ES256 resolver APIs remain available.
`CoseX5ChainIssuerAuthSigner` also supports the larger ISO suites through COSE's
explicit container API; its ES256 serialization remains unchanged.

The COSE 0.5 integration requires Rust 1.100. Application-specific ISO/AAMVA
profiles, certificate trust, revocation and conditional service policy remain
with the caller.

## Exact device authentication

`build_device_authentication_cbor()` preserves the supplied SessionTranscript
and a complete received `DeviceNameSpacesBytes` wrapper. A bare namespace map
is wrapped without changing its bytes. For a reader that already has the
complete expected authentication bytes, `verify_exact_device_authentication()`
borrows the guarded, generated `MdocDeviceAuthenticationVerificationInput`
and requires an explicit edition profile. It validates the payload shape and
encoding, then verifies the original bytes against the authenticated MSO key.

The generated authentication choice also carries detached `deviceMac` evidence.
`verify_exact_device_authentication_with_mac_key()` accepts the caller's
protected `CoseMacKey` and supports untagged HMAC 256/256 with an algorithm-only
protected header and empty unprotected map. The caller derives and binds that
key to its authenticated MSO device key and actual session; SSI never derives a
session key from unauthenticated input. Selecting the wrong verification
mechanism fails closed. Existing OpenID4VP response helpers remain explicitly
signature-only and reject device-MAC input.

The stock signer selects ES256/P-256, ES384/P-384, ES512/P-521, or EdDSA/Ed25519
for ISO authentication. An absent key algorithm inherits that exact suite from
the key's type and curve. An explicitly different registration rejects, even
when it names the same mathematical primitive. Authentication payload, key,
and serialization scratch allocations are protected through failure paths.
The legacy functions returning `Vec<u8>` transfer ownership to the caller,
which must protect and clear those returned bytes.

## License

Licensed under either the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
