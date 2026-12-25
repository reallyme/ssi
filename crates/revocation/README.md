# reallyme-revocation

**Credential revocation and suspension policy over resolved status evidence**

`reallyme-revocation` combines OCSP, CRL, and Status List evidence into a
protocol-neutral credential status decision. It includes bounded evidence
caching, composite evaluation, explicit soft-fail policy, and presets for
common trust profiles.

> Building an issuer, verifier, or wallet? Start with
> [`reallyme-identity`](https://crates.io/crates/reallyme-identity). Use this
> crate directly when the surrounding system already resolves status evidence.

## Scope

| This crate provides | The host application provides |
| --- | --- |
| Composite status evaluation | OCSP, CRL, and Status List retrieval |
| Bounded in-memory evidence caching | Transport, retry, and freshness scheduling |
| Explicit soft-fail behavior | Trust-store and network policy |
| Typed revocation decisions and errors | OpenID protocol sequencing |

Network access is never ambient. Callers supply resolved evidence through
explicit interfaces.

The portable policy and checker traits compile for native and Wasm targets.
Enable `crl-openssl` on native hosts to use the shared DER CRL verifier and
`CrlChecker`. A Wasm host that selects CRL policy must inject a
`StatusChecker` backed by its platform; without one, the composite decision
fails closed as unavailable unless another explicitly configured source
produces a terminal result.

### CRL verification profiles

For issuer-wide CRLs, pass `CompleteIssuer` to
`crl_openssl::parse_crl_der_with_policy`. General mdoc deployments can opt
into `NamedUri` for direct, all-reasons CRLs with a critical URI
issuing distribution point. `NamedUriAllowNoncritical` accepts the same
extension with either criticality and enforces its signed names in both
cases. The checker compares each name with a direct all-reasons distribution
point from the original certificate DER.

`IsoMdl` enforces the strict ISO mDL CRL profile. It requires a direct
v2 CRL, exact issuer Name encoding, matching ECDSA signature identifiers,
noncritical AKI and CRL number, and an empty set of entry extensions.
Callers supply the selected IACA and use the authenticated CRL number,
update window, and any applicable signed scope to manage revisions in their
own storage before installing evidence in a checker.

## Install

```toml
[dependencies]
reallyme-revocation = "0.10.0"
```

## License

Licensed under either the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
