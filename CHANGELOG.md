# Changelog

## 0.10.0

- Update Buffa to 0.1.7, Codec to 0.5.2, Crypto and COSE to 0.6.1,
  and JOSE to 0.10.1. Use release-readiness 0.10.0.
- SD-JWT issuance, disclosure processing, status verification and payload
  accessors use `reallyme_ssi_proto::generated::json::JsonValue`. The same
  type represents open JWK, DID and OAuth fields. Regenerate bindings from
  `identity/json/v1/value.proto`. The owned `from_json_value` and
  `to_json_value` conversions have been removed. Decode original input bytes
  through Codec and use `JsonValue::try_from(&decoded)`. Build object members
  with unique names and set one value per member. Decoding rejects duplicate
  names. Preserve the original signed bytes for signature verification.
- Use Buffa's bounded, wiping JSON output and checked packed-field decoding.
- Replace `claim_value_from_json` and `ClaimValue::from_json` with
  `claim_value_from_json_slice` on the original bytes. Parsing into a map
  loses duplicate names and may round numbers before validation.
- Handle the new `Result` from `localize_claims`. Invalid language tags and
  inconsistent registry entries now fail before display rows are allocated.
- Handle the new `Result` from `escape_field_segment`. It rejects invalid
  field names and fields over 128 UTF-8 bytes before escaping.
- Delegate lowercase Base32 multibase to Codec for did:me identifiers
  and DAG-CBOR CIDs. The wire encodings are unchanged.
- Enable checked integer overflow in release builds.
- PEM chain imports now accept at most 4,096 total blocks, including
  ignored labels. The existing limits of 10 certificates and 1 MiB per
  bundle still apply. Single-certificate imports read the first block.
- Preserve optional DID document text fields, including explicit empty
  values. Handle the new `Result` from `di_proof_from_proto`. The JSON
  projection rejects COSE proofs and external domain proof URLs that
  the current JSON model cannot represent.

- Breaking change. Claim openings use canonical protobuf bytes encoded as
  base64url. Reissue openings previously encoded as JSON arrays.
- Generate native SDK declarations, provider traits and error types from
  protobuf descriptors. Match errors by variant or reason code. Some display
  messages no longer include field values.
- OAuth signature verifiers receive borrowed `DpopHeader` and
  `AttestationPopHeader` values. Use their typed fields for policy checks
  and continue verifying the original signing input. The unused generic
  `JwtVerifier` trait has been removed. Key-binding JWTs now serialize
  generated claims directly, so newly signed payloads may differ in key order.
- Claims commands now accept JSON bytes and return wiping `ClaimValue`
  trees. Use `normalize_claims_json_slice` in place of `normalize_claims_json`
  or `transform_claims_json`. Duplicate members fail before projection.
  The byte parser now uses Codec's guarded JSON graph and its aggregate
  input, node, and work limits. It rejects integer overflow and nonzero
  decimals that would underflow to zero.
- DID and OAuth JSON admission use Codec. DID documents are limited to
  32 nested containers even when the innermost container is empty.
- Disabled VC encoders no longer accept a unit value as configuration.
  Use `None` for an unavailable encoder. For EUDI registration, serialize
  the value returned by `BoundedText::expose()` only at a trusted boundary.
- Add an opt-in status list JWT verifier for ES256 headers that repeat the
  certified public key. Require the same certificate chain and coordinates
  as the trusted signer. The existing certificate-only profile remains strict.
- Generate the closed header and public key projections from protobuf and
  reject unknown, duplicate, private, and mismatched key parameters.

## 0.9.3

- Bind selective committed openings to the holder and a single-use verifier challenge.
- Require COSE and its protobuf package at version 0.5.5 or a compatible patch.

## 0.9.2

- Expose issuer-authenticated SD-JWT VC types through a generated protobuf
  projection. Keep additional types in the signed payload and reject malformed
  or selectively disclosed aliases. Receipt policies still pin the primary type.

## 0.9.1

- Accept opaque string salts when verifying received SD-JWT disclosures.
  Issuance retains its existing salt requirements.
- Report authenticated SD-JWT validity failures before checking credential
  age or status.
- Extend tests for issuer trust in presentations and post-quantum signatures
  on committed credentials with the Wasm provider.

## 0.9.0

- Verify committed P-256 credentials issued through system and external
  signing providers while preserving their fixed-width signatures and proof
  bindings.
- Issue and verify committed credentials with ML-DSA-44, ML-DSA-65,
  ML-DSA-87, and all six SLH-DSA-SHA2 parameter sets. The credential envelope
  carries the exact algorithm tag and fixed-width signature. Exhaustive
  Rust matches on the credential protobuf algorithm require the new variants.

## 0.8.4

- Use ReallyMe Crypto 0.5.3, COSE 0.5.2, JOSE 0.8.3, and Codec 0.4.7.
- Export the schema-defined passport issuer profile from `reallyme-mdoc`
  without requiring a crypto provider feature.
- Verify SD-JWT receipts and stored credentials with a caller-authenticated
  leaf JWK from `x5c`, including ML-DSA and SLH-DSA JWT signatures. Bind AKP
  holder keys to the issuer-signed confirmation claim.
- Support ML-DSA-44, ML-DSA-65, and ML-DSA-87 for ReallyMe passport mdoc issuer
  authentication with an explicit certificate profile, and verify the
  authenticated device key against the presentation session.

## 0.8.3

- Use ReallyMe Crypto 0.5.2 and the stable SLH-DSA 0.2.0 backend for supported
  signing and verification operations, including did:me root attestations.
- Use release-readiness 0.9.14 to verify caret requirements for ReallyMe Rust
  dependencies and check the resolved Buffa version against the protobuf generator pin.
- Refresh the locked Brotli and C build tooling dependencies.

## 0.8.2

- Support SLH-DSA-SHA2-128s and SLH-DSA-SHA2-256s did:me Multikeys, core
  attestations, and CID proofs. The public v1 default profile accepts ML-DSA-87
  and SLH-DSA-SHA2-256s independently for Category 5 control and authentication.
- Use SLH-DSA-SHA2-256s for the root of new profiles with Category 5 authority.
- Create and validate public did:me v1 cores and updates, including terminal
  deactivation. Updates require the previous core's authorized threshold and a
  valid Category 5 attestation. CID proofs remain optional.

## 0.8.1

- Issue compact SD-JWT credentials and sign holder key-binding JWTs through a
  configured signing provider. Issuer and holder private keys can stay in
  provider custody. Holder key binding covers the selected disclosures and
  their serialization order, the verifier audience, and the nonce.
- Read bounded, unauthenticated issuer, key, credential type, and status
  selectors from compact SD-JWT credentials for trust and status resolution
  before verification.
- Use caret-compatible Cargo requirements for ReallyMe dependencies so
  consumers can take compatible updates. The SSI release still publishes the
  approved crates at one version and verifies the locked dependency graph.

## 0.8.0

All workspace packages, internal dependency requirements, and the standalone
fuzz workspace advance together to 0.8.0.

- Map all public Token Status List, trust facade, protobuf forwarding, issuance
  provider, provenance, JSON boundary, and X.509 projection/syntax errors to
  schema-defined SSI reasons. Preserve component domains and reason codes
  through credential, DID, presentation, and envelope error wrappers. Require
  exhaustive mappings for local enums and verify failure wire vectors with
  independent Rust and protobuf consumers. Callers matching the new `Upstream`
  variants can use `IdentityCoreErrorReason` for the protocol interpretation or
  `IdentityStackError` for the component-owned failure.

- Guard partial mdoc JSON projections, DID fragment serialization, and SD-JWT
  disclosure transformation and reconstruction. Serialize generated JSON into
  exact-size wiping buffers and protect authenticated payloads before semantic
  verification. Define the complete legacy Merkle key-binding payload in protobuf,
  preserving its existing JSON bytes and the shared extension's field name.
  Protect temporary SD-JWT digest comparisons and serialize SIOP's generated
  JWK thumbprint record into an exact-size wiping allocation.

- Admit did:jwk, did:web, EBSI documents, and ION initial-state JSON through the
  generated guarded graph. Preserve exact identifier/document bytes and existing
  validation policy while clearing object keys, values, and public-key scratch
  on validation failures. `DidJwkIdentifier` now implements `Drop` and
  `ZeroizeOnDrop` with redacted diagnostics; Rust consumers borrow `.jwk`
  while its owner lives.

- Add complete, bounded Authority Information Access projections through
  `CertificateProjections::authority_information_access()`. Descriptors retain
  original order, accessMethod OIDs, complete accessLocation GeneralNames, DER,
  extension presence, and criticality, including unknown methods and non-URI
  OCSP locations alongside URI locations.
- Reuse certificate-wide name and DER-work budgets, original-DER lifetimes,
  protected Unicode owners, and redacted diagnostics. Preserve the existing
  URI-only profile projection and leave application service/profile policy
  with callers.
- Add malformed-input, duplicate, resource-limit, ownership, and redaction
  regressions plus public consumer tests for native and WebAssembly targets.
- Align whole-certificate key extraction and DER validation with the shared
  64 KiB certificate limit. Preserve the separate 16 KiB SPKI and Name limits
  and return the typed certificate-size error above the certificate bound.
- Add bounded borrowed URI and mailbox syntax checks with schema-defined,
  redacted errors. Preserve identifier spelling; leave profile, authority-host,
  service and reachability policy with callers.
- Preserve exact transcript and namespace wrappers during device authentication.
  Add a guarded generated request for verifying complete caller-supplied expected
  bytes under an explicit edition. Bind exact ISO NIST and EdDSA registrations
  to authenticated key restrictions and protect serialization scratch.
- Apply the 2021 minimum major-type 0–5 argument rules in direct issuer
  verification, retaining permitted wider tags and floats. Draft verification
  continues to require preferred serialization.

- Hash and forward complete received issuer-item wrappers without normalization.
  Add explicit draft MSO RFU and known-major future-minor interpretation while
  retaining the existing 2021 API defaults and strict known-field validation.
- Protect issuer-validation certificate/key/payload owners and partial MSO
  projections, including cleanup on signature, resolver, parsing and time errors.
- Use Codec 0.4.3 borrowed spans and COSE 0.3.0 protected transfers with
  Crypto 0.4.2 and JOSE 0.5.1. Regenerate protobuf bindings with ReallyMe
  Buffa 0.1.2 and verify the release with Release Readiness 0.9.5.
- Use JOSE's generated provider contract for OAuth compact JWTs. DPoP and
  client-attestation proofs retain their protected header and payload bytes.
- Decode claim JWKs and OAuth challenge responses through generated guarded
  records. Use the guarded JSON graph directly for legacy presentation JWT
  verification, preserving numeric admission and existing wire fixtures.
- Return SPKI public-key bytes in `GuardedBytes` and retain protected JWK owners
  through verification and SD-JWT issuance. The Rust confirmation-key fields
  now accept `ProtectedJwk`; transferred SPKI bytes can use `into_zeroizing()`.

- Add certificate-backed status-list and identifier-list CWT verification with
  protected x5chain, mandatory expiry, bounded claims and typed binary revocation.
  Distinguish retrieval failure, expiry and staleness; protect and redact status
  claims and receipts. Keep the JWT protected-header allowlist unchanged.
- Add bounded Kani proofs and TLA+ models for credential acceptance, disclosure
  reconstruction, holder binding, mdoc authentication, trust, and replay
  retention. Preserve an indeterminate trust result when the candidate limit
  leaves a configured certificate anchor unsearched.
- Generate wipe-owning subject bundles and claim openings with ReallyMe Buffa,
  including their nested signature and key data. Private borrowed views support
  binary access, and owned messages retain their ProtoJSON representation.
- Extend generated zeroization to sensitive protobuf fields and protect partial
  presentation decoding. Rust callers that construct generated messages must
  use the guarded field types for those values.
- Retain received presentation, credential envelope, and status-list protobuf
  bytes for transparent forwarding, including unknown fields and their original
  encodings. Use the strict decoders when interpreting or verifying a message.
- Generate the legacy credential JWT, SD-JWT key-binding and disclosure
  projections, and Google Wallet delivery JSON from protobuf schemas. Preserve
  the existing signing bytes, numeric dates, and JSON field names. Use one
  generated projection for RFC 7638 inputs in OAuth, SIOP, and SD-JWT.
- Decode SIOP ID-token claims and subject keys with generated wiping owners,
  including partial audience arrays and later-field failures. Preserve the
  existing JSON audience representation and numeric dates.
- Decode Token Status List JWT claims and certificate-backed headers through
  generated guarded records. Protect partial certificate chains through
  malformed-input and resolver failures, preserving the protected-member policy.
- Generate the PKCE, PAR, authorization extension-map, and client-attestation
  authentication JSON records with guarded fields and decoding failure cleanup.
  Generate DPoP and client-attestation PoP claims and the issuer-aware signing
  projection. Preserve the public Rust records and established JSON output.
- Generate authorization-server metadata and the client-attestation, SIOP,
  and web delivery header projections with guarded decoding. Preserve JSON
  output, optional-list presence, grant labels, and typed validation failures.
- Generate DPoP protected headers and client-attestation key-binding claims.
  Preserve the existing public JSON-value boundary with a generated guarded
  value graph that retains full-width integers and existing map ordering.
  Wipe partial nested values and replaced duplicate values during decoding.
- Define SSI's SD-JWT artifact, disclosure metadata, and public disclosure JSON
  in the credential schema. Generated guards cover partial disclosure lists and record decoding
  while preserving the public Rust records and exact JSON output.
- Decode JAdES certificate identifiers, digest references, and WRPRC header
  projections with generated wiping owners. Preserve header bounds, duplicate
  rejection, forbidden-member policy, and original signed bytes.
- Return guarded claims and credential bytes from legacy JWT verification.
  Consumers of the Rust verifier APIs must use the generated claims and
  guarded credential byte types returned by those functions.

## 0.7.0

All workspace packages and internal dependency requirements advance together to
0.7.0.

- X.509 Name attributes retain their original ASN.1 class, tag number, and
  constructed form. Text is validated against its declared string encoding;
  callers constructing `NameAttribute` values must supply `encoding`.
- `reallyme-trust-x509::projections::project_certificate` provides bounded,
  DER-bound views of subject and issuer Names, separate SAN and IAN extensions,
  and complete ordered CRL distribution points with extension criticality and
  optional-field presence. Unsupported GeneralName structures retain their DER.
- Projections borrow their source certificate; decoded BMP/Universal strings
  use zeroizing owners and identifying values have redacted diagnostics.
- Existing certificate-path, signature, revocation, timestamp, SKI, and mdoc
  behavior remains available. Application-specific mdoc profiles stay outside
  these generic certificate projections.

## 0.6.2

All workspace packages, internal dependency requirements, and the fuzz workspace
advance together to 0.6.2.

- Publish Data Integrity as `reallyme-data-integrity` and presentation policy as
  `reallyme-vp-policy`. Rust imports use `reallyme_data_integrity` and
  `reallyme_vp_policy`; the composed SSI facade retains its existing module paths.
- Add `reallyme-trust-jades` and `reallyme-eudi-rp-registration` to the public
  release set. RP-registration consumes the renamed JAdES package in both
  provider lanes. These first publications retain version 0.6.2.
- Release all 35 public component packages in dependency order. Every public
  package must use the `reallyme-` namespace; release checks reject exceptions.
- Public component archives include their documentation, licenses, and test
  resources and are verified independently of the source checkout.

Existing protobuf field numbers and ProtoJSON field names are unchanged.

## 0.6.1

This patch adds explicit draft-07 Client Attestation PoP signing through
`AttestationPopRequest::sign_for_draft07`. The caller supplies the authenticated
client identifier for the `iss` claim; the existing `sign` method retains its
current claim set. Invalid and oversized identifiers return a typed error.

- The source-only EUDI registration crate adds an explicit TS5 v1.6 profile,
  strict version-specific parsing, and lossless registration-document encoding.
  Canonical profile material preserves fields used in service-definition binding.
  Source consumers with exhaustive `ProtocolProfile` matches must handle
  `Ts5V1_6`; the published crate API remains backward-compatible.
- Rust CI requires every validation lane and checks the dedicated fuzz dependency
  graph. Fuzz workflows build targets once before bounded execution. The bounded
  test runner accepts Cargo binary and example identifiers without broadening
  its filter syntax.
- Conformance metadata distinguishes accepted evidence from coverage gaps and
  keeps publication blockers explicit.
- `reallyme-etsi-eaa-conformance` joins the public package set with its requirement
  ledgers and dual-license files included. Cross-language contracts remain in
  the canonical SSI protobuf package.

All workspace crates advance together to 0.6.1. Existing protobuf field numbers
and ProtoJSON field names are unchanged.

## 0.6.0

This release updates the OAuth and EUDI issuance boundaries and uses
ReallyMe COSE 0.2.10 to emit mdoc issuerAuth certificate chains in the
unprotected header required by ISO/IEC 18013-5.

- PAR requests expose managed OpenID4VCI and Request Object fields. Extensions
  use `AdditionalAuthorizationParameters::try_insert` to reject duplicate
  protocol-owned parameters. Rejected and temporary authorization values
  are cleared from their owned allocations.
- OAuth clients can validate attestation-challenge responses, classify bounded
  DPoP nonce retries, and enforce an explicit authorization-response issuer policy
  with stable typed failure reasons.
- EUDI conformance uses structurally validated issuer-information summaries and
  ordered credential-reuse policy options. Certificate authentication and
  registered-attestation authorization remain the composing verifier's responsibility.

Rust consumers must update `ParRequest` construction and its extension map.
Source consumers of the private ETSI conformance crate must also update
`IssuerMetadataFacts` and `ReusePolicy::ArfAnnexIi` construction. Existing
protobuf field numbers and ProtoJSON field names are unchanged. All workspace
crates advance together to 0.6.0.

## 0.5.1

This patch accepts the 34-byte common-credential-root value encoding published
by `reallyme-zk-api` 0.2.0 in public SSI commitments. Precomputed issuance
signs the approved root and binds both its SHA-256 and Poseidon2 hash labels.
Generic SSI claim-opening verification still requires its own JCS transcript;
it does not reinterpret ZK openings as generic SSI openings.

All workspace crates advance together to 0.5.1.

## 0.5.0

This release gives ZK presentations a typed, protobuf-first shape: direct
credential, persona, and common-root presentations are separate variants.
Persona presentations identify private or public ownership, and common-root
proof packages keep credential status pointers inside the verified ZK data.
The released v1 credential wire fields retain their field numbers and
ProtoJSON shape; new persona and common-root profiles use distinct fields.
The Rust `ZkPresentation` struct becomes a tagged enum, so source consumers
must select a variant. SSI routes and evaluates presentation facts; the ZK
verifier remains responsible for authenticating proof packages, their profile,
issuer credentials, and status.

All workspace crates advance together to 0.5.0.

## 0.4.1

This release introduces `reallyme-trust`, a public certificate trust facade
over the released trust core, X.509, revocation, and protobuf packages.

- Certificate path decisions retain the selected leaf-to-anchor SHA-256 path,
  selected anchor, policy, evaluation time, status evidence, and fixed failure
  reasons.
- An explicit portable signature backend verifies supported certificate
  signatures and fails closed when an algorithm, path constraint, or required
  status capability is unavailable.
- An opt-in OpenSSL backend retains native strict path validation and broader
  certificate-signature algorithm support for existing consumers.
- The facade's publication graph uses registry-sourced trust core and X.509
  packages, with a single X.509 certificate type for callers and backends.
- Decision evidence redacts linkable identifiers from debug output and clears
  them on drop.

## 0.4.0

This release raises the minimum supported Rust version to 1.99, updates the
pinned Crypto, Codec, COSE, and JOSE dependencies, and changes the public
credential proof-binding API.

- Credential proof bindings now include the transaction-data hash in the
  session commitment and an issuer signature over the credential validity
  interval and status pointer. `CredentialProofBinding` gains a required field,
  and `credential_binding` gains a required argument.
- SD-JWT disclosure selection gains an exact-scope API that rejects selected
  parent disclosures containing cleartext claims outside the requested paths.
- WRPRC authentication retains the presented signer certificate chain and
  exposes authenticated registration scope, canonical registry and status
  URIs, and registrar-provided descriptions for trust and consent evaluation.
- Status-list verification exposes authenticity and freshness checks without
  selecting a private status index.
- `reallyme-mdoc` declares the `reallyme-codec/base64url` feature used by its
  data-element projection, so the published crate compiles in isolation.

## 0.3.4

This patch release aligns DPoP HTTP target URI validation with RFC 9449 by
ignoring query and fragment components during `htu` comparison without
weakening the surrounding HTTPS URL policy.

### DPoP target URI normalization

- `normalize_uri_without_query_or_fragment` now parses the bounded target as a
  URL, removes its query and fragment, and then applies the remaining HTTPS,
  authority, userinfo, and host checks.
- Raw backslashes remain rejected before WHATWG URL parsing so an ambiguous
  authority or path cannot be reinterpreted during normalization.
- Signed-proof coverage demonstrates query-only, fragment-only, and combined
  normalization, with negative controls for scheme, host, path, userinfo,
  backslashes, malformed URLs, replay, `ath`, and `cnf.jkt` binding.
- All workspace crates, including source-only internal crates, advance in
  lockstep to version 0.3.4.

## 0.3.3

This patch release adds certificate-path verification for IETF Token Status
List JWTs without changing the existing raw-key verifier.

### Token Status List certificate authentication

- `verify_token_status_list_jwt_with_x5c` parses a bounded, leaf-first `x5c`
  protected header and passes the exact DER chain plus verification time to a
  caller-supplied X.509 path resolver.
- The new verifier accepts only `alg = ES256`, `typ = statuslist+jwt`, and
  `x5c` in the protected header. It rejects duplicate members, alternate key
  selectors, empty or malformed `x5c` encodings, and per-certificate,
  path-count, aggregate-path, and compact-JWT limit violations before trust
  resolution. The caller's resolver remains responsible for DER certificate
  and path validation.
- Resolver-authenticated leaf keys are validated and canonicalized through a
  P-256 JWK before JWS verification. The existing subject, decompression,
  status-value, index, `iat`, `exp`, `ttl`, and local freshness checks remain in
  force.
- `verify_token_status_list_jwt` retains its original raw-key contract and
  continues to reject embedded `jwk` and `x5c` key material.
- All workspace crates, including source-only internal crates, advance in
  lockstep to version 0.3.3.

## 0.3.2

This patch release hardens OAuth Authorization Server metadata discovery for
authenticated local OIDF self-assessment without weakening the default public
Internet destination policy.

### Metadata transport hardening

- `MetadataAddressPolicy` makes the destination class explicit. The default
  `PublicInternet` policy retains the existing public-address SSRF and DNS
  rebinding defenses; `LoopbackOnly` accepts only non-empty, all-loopback DNS
  results and still requires HTTPS.
- Metadata transports now return bounded response and connection evidence.
  Discovery verifies the connected peer, exact `NonZeroU16` port, authenticated
  TLS hostname, effective URL, redirect-free status, JSON media type, response
  length, strict JSON shape, and exact metadata issuer before accepting a
  document.
- The 0.3.1 `MetadataFetcher::fetch_metadata_json` hook remains for source
  compatibility but is not used by discovery. Adapters must implement
  `fetch_metadata_response` to satisfy the hardened contract.
- All workspace crates, including source-only internal crates, advance in
  lockstep to version 0.3.2.

## 0.3.1

This patch release exposes the already-validated metadata connection port at
the OAuth transport boundary, allowing HTTP adapters to consume one complete
DNS-pinned connection authority without reparsing the URL.

### API hardening

- `MetadataFetchRequest::port()` returns the validated destination as a
  `NonZeroU16`. Standard HTTPS produces port 443, explicit HTTPS ports are
  preserved, and an explicit zero port fails closed with `InvalidUrl` before
  DNS resolution or metadata retrieval.
- All workspace crates, including source-only internal crates, advance in
  lockstep to version 0.3.1.

## 0.3.0

This release hardens authentication and verification boundaries while preserving
the existing EUDI and OpenID protocol profiles. The `did:me` core wire format
changes to authenticate its externally visible projection commitment.

### Security

- Every evaluated credential and presentation failure is terminal and remains
  visible in the verification report. Requested checks are mandatory, while an
  absent optional check remains explicitly skipped rather than fabricated.
- OAuth client-attestation trust receipts are bound to the exact compact JWT,
  and DPoP access-token verification requires the confirmed key thumbprint.
  Client-attestation envelopes accept ordinary JOSE parameters, including the
  HAIP `x5c` header, and treat `iat` as an optional claim whose time is checked
  when present.
- OCSP processing rejects ambiguous duplicate certificate responses, accepts
  interoperable SHA-256 and SHA-1 CertIDs, derives issuer identifiers from the
  authenticated issuer key, rejects unsupported critical response extensions
  and oversized nonces, and treats response certificates as untrusted
  chain-building material. Parsed responses are sealed verification receipts;
  the WebAssembly lane fails closed when no Rust verifier is available.
- OCSP response and delegated-responder certificate signatures using SHA-1 or
  MD5 are rejected. Embedded delegated-responder certificates must carry an
  appropriate digital-signature key usage. JAdES validation rejects the
  unsupported `sigD` signature-detached mechanism instead of ignoring it.
- CRL parsing validates the issuer CA profile, authority-key identifiers, and
  revocation reasons before issuing an opaque parsed-CRL capability. Checking a
  CRL also verifies that its issuer key authenticates the target certificate.
  The default freshness policy honors the authenticated `nextUpdate`; a maximum
  age remains available as an explicit relying-party policy.
- `did:me` signs every externally visible projection field, binds the genesis
  identifier inside the core engine, and exposes trusted-head and observed-
  successor validation for rollback and equivocation resistance.
- TSL pointer verification derives signer authorization from an authenticated
  parent list and applies the correct QWAC and QSeal certificate profiles.
  Qualified-type determination evaluates ASi and Sie restrictions before leaf
  claims, combines every purpose-scoped row for one service key, and cannot
  mask a withdrawal with a sibling grant. Structurally ambiguous service rows
  become non-authorizing without discarding unrelated providers, and semantic
  projection occurs only after XML signature validation.
- Trusted-list projection accepts bounded deployed SKI representations, exact
  duplicate service rows, and repeated current-state history rows without
  weakening authorization. Noncanonical SKIs remain non-binding, while a
  conflicting duplicate or malformed policy qualifier makes only that service
  key indeterminate. ASi remains independently available when qualification
  syntax is malformed, and an indeterminate key remains a fail-closed barrier
  at every evaluation time without erasing its authenticated history. A fixed
  30-document EU snapshot corpus guards this boundary.
- Presentation verification requires configured nonce and audience bindings,
  validates ZK expiry, and removes the stateless SIOP response entry point.
  Both disclosure-policy engines share empty-policy, duplicate-path, and exact
  predicate-operand semantics. Status evidence is bound to the presentation's
  authenticated status reference, and its signer is read only after signature
  verification.
- Committed-credential proofs verify against a caller-trusted issuer key and
  reject raw P-256 keys whose bytes do not match their declared SEC1 encoding.
- Legacy status lists receive a 24-hour maximum-age ceiling through the default
  `verify_status` policy, and token-list `exp` deadlines are exclusive.
  Composite credential revocation verification always checks the credential's
  own status-list entry as well as the issuer certificate.
  Replay storage uses store-owned wall time to validate
  exclusive absolute expiries, monotonic deadlines, protocol namespaces, a
  global capacity limit, and bounded per-protocol quotas. WebAssembly callers
  inject a clock because the platform has no portable process-monotonic clock.
- Brotli decoding rejects trailing data and non-RFC large-window streams, caps
  its RFC decoder window and output storage, and returns zeroizing, right-sized
  plaintext storage. Standard windows through WBITS=24 remain compatible with
  0.2.x and other RFC encoders even when the plaintext limit is smaller.
- SIOP request state values require at least 22 encoded characters, sufficient
  to carry 16 random bytes in unpadded base64url. Device-signed mdoc
  elements require matching MSO key authorizations, and empty authorization
  objects cannot be issued. SIOP callers remain responsible for generating the
  state value with at least 128 bits of cryptographic entropy.
- OAuth discovery rejects non-public issuer and endpoint URLs, including
  alternate IPv4-in-IPv6 encodings and local host aliases. Attestation client
  authentication applies the same restriction to JWT `aud` and configured
  expected-audience URLs.
- `did:web` rejects path-normalization aliases and percent-encoded unreserved
  characters, including percent-encoded port separators such as `%3A443`.
  Standard JWK verification-method pairs and extensible Multikey codecs remain
  accepted. `did:key` accepts only its canonical base58btc representation;
  `did:cheqd` UUIDs are canonical lowercase; and EBSI verification methods are
  restricted to P-256 with absent `alg` or `ES256`, and secp256k1 with absent
  `alg` or `ES256K`, for the current legal-entity profile. Active EBSI registry
  documents must identify at least one controller.
- did:me Payment-profile secp256k1 authorities remain valid for authentication,
  assertion, invocation, and relationship-only updates.
- did:ion uses the reference-node `test` segment and the typed
  `IonNetwork::Testnet` variant. The former `testnet3` spelling is rejected as
  an unsupported network rather than treated as an alias.
- `did:jwk` rejects RSA public keys below 2,048 bits or above 16,384 bits,
  even moduli, public exponents longer than eight bytes, and fully specified
  algorithm names such as `Ed25519` and `ESP256` where JOSE identifiers are
  required.
- Authenticated TSL pointer-parent failures map to the dedicated protobuf
  reason `TSL_POINTER_INVALID_PARENT` (1071), preserving the failure on the wire.
- mdoc issuance bounds authorization identifiers and implementation-defined
  key information. X5Chain verification evaluates the document signer at the
  authenticated MSO signing time while separately requiring the IACA trust
  anchor to be valid at presentation time. Revocation policy remains necessary
  because the issuer-chosen signing time is not external proof of issuance.
  Committed proofs validate uncompressed P-256 points before binding them to
  the trusted issuer key.

### Privacy and robustness

- mdoc digest identifiers are randomized, and projected mdoc JSON values are
  zeroized on drop.
- SD-JWT top-level disclosure classifies dotted and URI claim names by
  structure rather than path-string syntax. Presentation selection indexes
  reconstructed arrays, ignores decoys, rejects absent requested paths, and
  bounds requested path count, depth, and component size. Unprotected JWS
  `crit` is rejected because critical parameters must be integrity protected.
  RFC 9901 general JSON serialization accepts ordinary unprotected JWS members
  such as `kid` on every signature while keeping `disclosures` and `kb_jwt`
  exclusive to the first signature. SD-JWT VC issuance rejects missing `vct`
  before signing when the selected media type requires it.
- Numeric claims normalize equivalent signed and unsigned values before
  commitment while preserving the 0.2.x `RM-CV-JCS-V1` integer tags, and
  committed-credential salts are zeroized on all paths. RFC 3339 date-times
  retain their authenticated lexical offset so re-issued 0.2.x openings remain
  byte-compatible. Values outside the RFC 8785 safe-integer range of
  ±(2^53 - 1) fail with typed `ClaimValueNotCanonical`.
- Generated conformance evidence records every configured fuzz target and
  fails if an expected target is missing. Local evidence references are checked
  against real test functions and both positive and negative evidence.
- `protocol-wire-formats.json` provides versioned, language-neutral vectors for
  the legacy SD-JWT `disclosure_set_hash`, the did:me
  `es256-jws-cid-2025` payload, canonical contact CBOR, and the CA-bound X.509
  trusted-list policy. The X.509 suite records its eight actual cases.
- Published crate preflight builds and runs tests from each extracted crate
  archive, preventing tests from relying on files outside the package. Preflight
  also attests the exact reviewed archives. Publication reproduces and compares
  each archive before invoking `cargo publish`, then verifies both new and
  resumed crates.io archives against the reviewed bytes.

- Wallet-attestation receipts accept the default revocation-policy exemption
  only at the authenticated trust anchor; leaves and intermediates still
  require explicit `Good` evidence. Presentation policy binds a supplied
  verified credential to the presentation's authenticated `envelope_hash`.
  Trusted-list sequence rollback preflight reads only bounded sequence metadata
  from unsigned XML; full semantic projection remains post-authentication.

### Breaking API changes

- Public security error enums are marked `#[non_exhaustive]` where downstream
  exhaustive matching would prevent compatible typed-state additions.
- Public enums across the credential, claims, status, mdoc, OAuth, SD-JWT,
  revocation, trust, X.509, and presentation crates are now non-exhaustive.
  Callers must use wildcard match arms and must not rely on implicit numeric
  discriminants, which changed where typed failure variants were added.
- Typed additions include `KeySetError` reasons,
  `OcspError::Unsupported`, `TslStructureFailure::ServiceHistoryOrder`,
  `DidValidationCode::TransitionEquivocation`, `VcError::ClaimValueNotCanonical`, and
  `CertificateStatus::NotChecked`. The `KeySetError` protobuf mapping changes
  the stable reason transmitted to Swift, Kotlin, and TypeScript callers.
- `TrustDecision`, `VerifiedTokenStatusList`, and parsed CRL values can only be
  created by their verification or parsing pipelines. Callers use read-only
  accessors instead of constructing these security capabilities directly.
- `VerifiedSdJwt`, `VerifiedMdoc`, and `VerifiedMdocDeviceResponse` likewise
  expose authenticated state through accessors instead of public fields.
  Verified mdoc values and several presentation-domain models no longer
  implement `Clone` so sensitive authenticated projections are not duplicated
  implicitly.
- Security-bearing verified result types are sealed throughout the credential,
  presentation, trust, status, revocation, and envelope crates. Downstream
  callers obtain them from verification APIs and use read-only accessors.
- The standalone CRL core crate has been removed. The published
  `reallyme-revocation` crate accepts CRL decisions through the portable
  `StatusChecker` boundary; its OpenSSL parser and checker remain a
  source-workspace implementation and are not published in 0.3.0.
- SIOP authentication response verification takes the expected state in its
  only public protocol entry point.
- Committed-credential proof binding requires the trusted issuer public key.
  The unauthenticated `verify_merkle_only` entry point has been removed.
- QEAA validation is represented by the typed verification-provenance and
  compliance pipeline. `QeaaValidationPolicy` is renamed to
  `QeaaMetadataPolicy`; `validate_qeaa_compliance` and
  `validate_qeaa_compliance_with_policy` are renamed to
  `screen_qeaa_metadata` and `screen_qeaa_metadata_with_policy`.
- `SingleUseStore` operations require a `SingleUseNamespace`, no longer accept
  caller-supplied current time, and use the store's `SingleUseClock`. That clock
  now returns paired wall and monotonic readings through `SingleUseTime`.
  `SingleUseError::ClockRollback` is removed; rollback and forward-correction
  behavior is handled by bounded clock readings and both absolute and monotonic
  expiry deadlines instead. Constructors backed by the system clock are not
  available on `wasm32-unknown-unknown`; WebAssembly callers inject a clock.
- `DidCore` includes its signed projection commitment, and `BrotliError`
  includes distinct trailing-data and oversized-window variants. Both
  `brotli_compress` and Brotli decompression now return
  `Zeroizing<Vec<u8>>`.
- did:me validation rejects duplicate public-key material under different
  verification-method identifiers. Existing histories that relied on key-ID
  aliases must rotate to unique key material before adopting 0.3.0; accepting
  aliases would let a compromised key survive identifier-based recovery.
- `CredentialRevocationVerificationInput` and
  `verify_credential_revocation_status` require authenticated credential
  status-list evidence in addition to certificate-revocation evidence.
  `CompositeRevocationPolicy::prefer_statuslist` is now required, and
  `CredentialStatusListVerifier` implementations must provide the
  authenticated signer through `verified_signer`.
- The OpenSSL OCSP parser accepts certificate DER instead of OpenSSL handles;
  nonce-aware verification is available through
  `parse_ocsp_response_der_with_nonce`. Response construction and certificate
  binding are private to the verifier backend, while the dispatch crate owns
  the sealed `ParsedOcspResponse` receipt and its read-only accessors.
- `DidResolveRequest` adds an optional owned `trusted_head`, and messaging
  pre-key discovery requires a `DidTrustedHead`, so returned chains must prove
  they extend caller-pinned state before any successor data is consumed.
- `AuthorizationServerMetadata` is non-exhaustive, includes `jwks_uri`, and is
  constructed with `AuthorizationServerMetadata::new`. Attestation validation
  contexts add the expected client identity, trust-evidence construction now
  requires the authenticated compact attestation and verification time, and
  verified attestation PoP claims are exposed through accessors.
- SD-JWT verification policies add required-expiration controls, and verified
  SD-JWT payloads, disclosures, and key-binding data are exposed through
  accessors rather than public fields. Legacy ReallyMe KB-JWT payloads now bind
  the exact canonical disclosure set through `disclosure_set_hash`; the v2
  wire contract is recorded in the portable protocol vector suite.
- mdoc validity carries optional `expectedUpdate`; issue configuration carries
  device-key authorizations and bounded key information; x5chain verification
  passes the authenticated MSO signing time to the resolver and returns both
  document-signer and IACA validity intervals. The resolver signature therefore
  changes. The former `MdocEnvelopeStatus` enum is replaced by typed envelope
  errors.
- Status-list verification seals `VerifiedTokenStatusList`; use its accessors
  instead of the removed `status_bit` and `token_status_value` helpers.
  Revocation composition no longer exposes mutable `statuslist` or
  `require_verified` policy fields.
- `DidApiError` carries did:web failures through the typed
  `DidWeb(DidWebErrorReason)` variant. The corresponding protobuf reasons now
  preserve individual did:web transport and document-validation failures.
- Trust evaluation reports `PurposePolicyMismatch` when a receipt purpose is
  paired with a policy that does not enforce that purpose's requirements.
- Trusted-list ingestion requires the last accepted sequence number and rejects
  authenticated rollback before returning a verified list.
- The X.509 trusted-list helper is now explicitly a policy-only projection,
  binds CA/QC service identities to a CA certificate rather than an end-entity
  leaf, and requires a concrete validation time. `TslTrustService`,
  `validate_tsl_trust_service_for_leaf`, and the `require_leaf_binding` policy
  field are replaced by CA-bound `TslCertificateBinding`,
  `evaluate_tsl_service_policy_for_ca`, and `require_ca_binding`.
  `CertificateIdentityFacts` also adds the canonical `subject_name_der` field.
  The corresponding portable policy vector is versioned as
  `reallyme.identity.conformance.x509_trust_policy.v2` because the projected
  `leaf` and `require_leaf_binding` members became `service_ca` and
  `require_ca_binding`.
- X.509 policy evaluation no longer accepts `PublicKeyProfile::Other`, including
  unclassified RSA-PSS and ML-DSA keys, under the default policy. Callers must
  select a policy with an explicitly supported public-key profile.
- The permissive disclosure-policy constructors `VpPolicy::dev_default` and
  `VpPolicy::unsafe_permissive_for_tests` have been removed; callers construct
  an explicit policy.
- VC validation exposes typed errors for required expiration, SD-JWT digest
  algorithm, presentation binding, and trusted issuer-key mismatches.
- Presentation validation entry points `verify_presentation` and
  `validate_presentation` are replaced by `evaluate_presentation_policy`. Its
  wire result member is renamed from `valid` to `policySatisfied`.
- SIOP resolver implementations must provide `is_authentication_method`; a key
  that merely resolves is no longer implicitly authorized for authentication.
- Generated protobuf messages implement `Drop` for zeroization. Rust callers
  can no longer construct those types with struct update syntax such as
  `..Default::default()` and must use setters or explicit construction.
- `JwtVcPayload` implements `ZeroizeOnDrop` and is no longer freely movable out
  of borrowed or dropping containers.
- The `es256-jws-cid-2025` did:me proof payload changes from `current_core` to
  the versioned `[current_core, created]` tuple. Contact CBOR version 1.0 is
  accepted only in its deterministic ciborium encoding. Both byte contracts
  are pinned by the portable protocol vector suite.

All workspace crates, including source-only internal crates, use version 0.3.0.

### Known limitations

- The checked-in EU trusted-list corpus is a fixed interoperability fixture,
  not runtime trust data and not a bundled trust service. Deployments must
  authenticate and freshness-check the lists selected by their trust policy.
- Native X.509, CRL, OCSP, and XML-signature providers are not silently
  emulated in WebAssembly. A deployment without an explicitly supported
  provider fails closed with the corresponding typed unavailable result.
- An mdoc document-signer certificate is evaluated at the authenticated MSO
  signing time, while the IACA is evaluated at presentation time. Revocation
  evidence remains necessary because the issuer-selected signing time is not
  independent proof of issuance time.
