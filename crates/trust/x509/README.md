# reallyme-trust-x509

**Portable X.509 parsing and policy for identity trust decisions**

`reallyme-trust-x509` parses certificates, verifies bounded chain signatures,
and evaluates data-driven certificate policy. It includes eIDAS and EUDI
profiles, qualified-certificate statement parsing, and typed trusted-list
service projections.

> Building an issuer, verifier, or wallet? Start with
> [`reallyme-identity`](https://crates.io/crates/reallyme-identity). Use this
> crate directly when implementing the X.509 parsing and policy boundary.

## Scope

| This crate provides | The host application provides |
| --- | --- |
| Bounded DER and PEM parsing | Certificate and trusted-list retrieval |
| Certificate metadata and QCStatements | Path discovery and trust-store management |
| eIDAS/EUDI policy presets | Application trust policy |
| Portable chain-signature verification | Final trust decisions |

## Install

```toml
[dependencies]
reallyme-trust-x509 = "0.10.0"
```

The default feature set supports parsing without a cryptographic provider.
Enable `native` for native signature verification, or `wasm` for WebAssembly.
Both support RSA PKCS#1 v1.5 with SHA-256 and every combination of the named
issuer curves P-256, P-384, and P-521 with SHA-256, SHA-384, and SHA-512.
The signature identifier selects the hash independently of the issuer SPKI
curve. Verification hashes original TBS bytes once and accepts valid high-S
and low-S DER signatures on path links and the selected anchor's self-signature.

Standalone and certificate SPKI extraction returns guarded public-key bytes.
Borrow `public_key.as_slice()` for inspection or use
`public_key.into_zeroizing()` to transfer ownership while retaining cleanup.
The owning result and identifying byte fields redact diagnostics and wipe on drop.

## Lossless certificate projections

```rust
use reallyme_trust_x509::projections::{project_certificate, ProjectionError};

fn inspect(der: &[u8]) -> Result<(), ProjectionError> {
    let certificate = project_certificate(der)?;
    for rdn in certificate.subject().rdns() {
        for attribute in rdn.attributes() {
            let encoding = attribute.value().encoding();
            let text = attribute.decoded().text();
            // Apply the application's attribute policy to encoding and text.
            let _ = (encoding, text);
        }
    }
    let issuer_names = certificate.issuer_alternative_names();
    let distribution_points = certificate.crl_distribution_points();
    let _ = (issuer_names, distribution_points);
    Ok(())
}
```

The immutable views borrow the original DER. An existing `X509Certificate`
owner also exposes `projections()`; changing its legacy profile fields cannot
change the source of those views. Attribute OIDs, value identifiers, RDN grouping,
order, multiplicity, GeneralName alternatives, and CRL field presence remain
available without flattening. Absent extensions return `None`; a present CRL
`reasons` value with no set bits remains `Some`.

UTF8String, NumericString, PrintableString, IA5String, VisibleString, BMPString,
and UniversalString are validated against their declared encodings. BMP and
Universal text uses zeroizing owners with a single bounded allocation. Other
attribute syntaxes, including TeletexString, are explicitly uninterpreted and
retain their exact identifier and content; they are never guessed from text.
X.400 and EDI GeneralNames are explicitly unsupported structured alternatives
whose original DER is retained. All identifying diagnostics are redacted.

The boundary rejects duplicate extensions, non-canonical framing, malformed
supported strings, malformed selected extensions (including noncritical ones),
and bounded-work violations. Limits cover certificate bytes, DER nesting and
elements, total attributes, total GeneralNames, extensions, and distribution
points. The view does not authenticate the certificate, resolve a relative CRL
name, or impose ISO/AAMVA, IACA, or OCSP-service policy. Existing path, signature,
revocation, timestamp, SKI, and SSI mdoc APIs retain their roles.

## Complete Authority Information Access

Use `CertificateProjections::authority_information_access()` for the complete extension.
An absent extension returns `None`; a present extension retains its criticality
and original AuthorityInfoAccessSyntax DER.

`access_descriptions()` preserves every descriptor in encoded order, including
repeated methods. Each descriptor exposes its original DER, its validated
`access_method()` OBJECT IDENTIFIER as exact DER/content octets, and its full
`access_location()` GeneralName. Unknown methods and non-URI OCSP locations
remain visible, including a non-URI descriptor alongside a URI descriptor.
No URI normalization, network access, or OCSP/ISO service policy is applied.
The existing URI-only `CertificateProfile::authority_information_access` remains
available with its existing behavior.

The extension has a 64-descriptor limit and shares the existing certificate-wide
GeneralName, distinguished-name attribute, and DER-work budgets. Locations reuse
the same GeneralName validation, borrowed original-DER views, protected Unicode
owners, and redacted diagnostics as SAN, IAN, and CRL distribution points.

## Borrowed GeneralName syntax

`validate_general_name_uri()` and `validate_general_name_mailbox()` provide
bounded, borrowed syntax validation for projected URI and rfc822Name text.
They preserve the original spelling and quoting and return fixed generated
error reasons without retaining input. URI validation uses RFC 3986 syntax
without URL repair or normalization; mailbox validation uses RFC 2821 Mailbox
syntax, with an explicit unsupported result for unknown address-literal tags.
Scheme-specific constraints, certificate-profile rules, reachability, and
issuing-service ownership remain application policy. These checks supplement
the projection's declared ASN.1 string-encoding validation.

## License

Licensed under either the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
