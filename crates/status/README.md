# reallyme-credential-status

**Bounded credential status-list models, issuance, and verification**

`reallyme-credential-status` implements local Status List and Token Status List
processing for ReallyMe credential infrastructure. It provides typed models,
canonical signing payloads, compact status-value packing, resource limits, and
signature-verification boundaries.

> Building an issuer, verifier, or wallet? Start with
> [`reallyme-identity`](https://crates.io/crates/reallyme-identity). Use this
> crate directly when implementing the credential status layer.

## Scope

| This crate provides | The host application provides |
| --- | --- |
| Status List and Token Status List models | Status resource retrieval and caching |
| JWT and CWT issuance and verification boundaries | DID and trust resolution |
| Bounded decoding and index validation | OpenID/OAuth transport |
| Optional protobuf conversion | Persistence and service policy |

## Install

```toml
[dependencies]
reallyme-credential-status = "0.10.0"
```

The default `native` feature enables the native cryptographic provider. Use
`default-features = false` with `wasm` for WebAssembly, or enable `proto` for
protobuf conversions.

## Certificate-bound Token Status Lists

Use `verify_token_status_list_jwt_with_x5c` when the Token Status List signing
key is authenticated through the JWT's protected `x5c` path. The caller
supplies an X.509 resolver that validates the exact leaf-first DER chain at the
provided verification time and returns the authenticated leaf P-256 key. The
presented chain is never used as a trust source.

Use `verify_token_status_list_jwt` for an issuer key already authenticated by a
different trust mechanism. That raw-key API continues to reject embedded key
material.

## Certificate-backed CWT revocation

`verify_token_status_list_cwt_with_x5chain` and
`verify_identifier_list_cwt_with_x5chain` require tagged COSE Sign1, protected
`x5chain`, an exact expected signature algorithm, and the protected media type
`application/statuslist+cwt` or `application/identifierlist+cwt`, respectively.
The resolver validates the leaf-first chain, certificate purpose and validity
against deployment-controlled trust at the supplied time, and returns the
actual authenticated leaf key as `Zeroizing<Vec<u8>>`. The presented chain
provides no trust anchor. Unprotected chains and raw-key substitution reject.

For an explicit ISO curve-bound policy, use
`verify_token_status_list_cwt_with_x5chain_and_suite` or
`verify_identifier_list_cwt_with_x5chain_and_suite`. Each takes a shared COSE
`containers::SignatureSuite` and `&dyn containers::CertificateValidator` in place
of the algorithm and key-resolver callback. Select exactly ES256/P-256,
ES384/P-384 or ES512/P-521 using `SignatureSuite::iso`. Configure the validator
for the supplied verification time; it must authenticate the original path,
purpose and effective key, returning the original selected leaf DER together
with its stable curve-bound `VerificationKey` capability. Shared COSE checks
the received protected chain against that selection and authenticates the exact
legacy registration, protected bytes and payload. It never replaces a legacy
registration with a fully specified modern identifier or infers a curve from it.
The existing generic algorithm entry points retain their supported algorithms.

Both APIs require a matching publication `sub`, unsigned `iat`, mandatory `exp`,
and valid optional `ttl`. Expiry is exclusive. Freshness is bounded by the
smaller of `ttl` and the local maximum age; `Expired`, `Stale`, `NotYetValid`,
`CertificatePathRejected`, and `Authentication` remain distinct typed errors.
Pass borrowed token bytes directly, or `RetrievedStatusCwt::Unavailable` when
the transport owner could not retrieve them. Unavailability returns
`RetrievalUnavailable`; it never produces an active-status receipt.

The status-list API authenticates claim 65533 with `bits = 1` and a bounded CBOR
byte-string `lst`. Use `VerifiedTokenStatusList::revocation_status(index)` for
`RevocationStatus::Active` or `RevocationStatus::Revoked`. Invalid indices reject.

The identifier-list API authenticates claim 65530 and rejects claim 65533.
Its `identifiers` map has byte-string keys and bounded metadata maps whose keys
must be text strings or integers. Optional `aggregation_uri` must be bounded
text; bounded unknown text-labelled RFU fields remain uninterpreted authenticated
data in the original payload. The library performs no aggregation retrieval. A
`VerifiedIdentifierList` retains the exact signed payload in a zeroizing owner;
`status(identifier)` returns `Revoked` for presence and `Active` for absence.
Identifiers are compared as exact bytes. The limits are 4096 identifiers, 256
bytes per identifier, 32 metadata entries per identifier, 32 levels of CBOR
nesting, and the shared codec work/node budget, within a 700000-byte envelope.
Duplicate keys, malformed values, oversized inputs and decompression overflows
reject with fixed typed errors. No identifying payload appears in diagnostics.

Existing raw-key JWT/CWT APIs retain the generic IETF draft-21 profile, including
its optional `exp` and supported multi-bit statuses. Their authenticated claims
and receipts now zeroize on drop and redact diagnostics. The JWT x5c header
allowlist remains `alg`, `typ`, and `x5c`.

## Signing payload version

The proprietary `StatusList` signing payload uses the `reallyme.status-list.v2`
domain and authenticates the signature algorithm alongside the list fields.
Issuers must re-sign lists produced with the previous payload encoding. Verifiers
do not accept the old encoding as a fallback. The JWT and CWT Token Status List
wire formats are unchanged.

## License

Licensed under either the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
