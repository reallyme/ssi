// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;
use std::collections::{BTreeSet, HashMap, HashSet};

use reallyme_codec::base64url::{base64url_to_bytes, bytes_to_base64url};
use reallyme_crypto::core::{HashAlgorithm, RngOutputKind};
use reallyme_crypto::csprng::{generate_bytes, OsSecureRandom};
use reallyme_crypto::dispatch::hash_digest;
use reallyme_crypto::jwk::Jwk;
use reallyme_jose::jwt::{
    encode_signed_jwt_with_header_options, encode_signed_jwt_with_signer_and_header_options,
    JwtError, JwtHeaderEncodeOptions,
};
use reallyme_jose::Signer;
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use serde_json::{Map, Value};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::disclose::{
    create_array_element_disclosure, create_object_property_disclosure, decode_disclosure,
    DisclosureKind, ARRAY_DIGEST_CLAIM_NAME, SD_CLAIM_NAME,
};
use crate::registered_claims::is_non_selectively_disclosable_claim;
use crate::sensitive::{zeroize_json_value, zeroize_strings, JsonOwner};
use crate::{digest_disclosure, serialize_sd_jwt_compact, SdJwtEnvelopeError, SdJwtHashAlgorithm};
use reallyme_ssi_proto::GuardedJsonString as GuardedDigest;

const SD_ALG_CLAIM_NAME: &str = "_sd_alg";
const DEFAULT_SALT_BYTES: usize = 16;
const DECOY_DIGEST_BYTES: usize = 32;
const DEFAULT_ISSUER_TYP: &str = "dc+sd-jwt";
const VC_ISSUER_TYP: &str = "vc+sd-jwt";
const JWT_TYP: &str = "JWT";
const DEFAULT_MAX_DEPTH: usize = 64;
const DEFAULT_MAX_NODES: usize = 16_384;
/// Hard ceiling applied to caller-supplied processing depth. Recursive
/// processing is bounded by this value regardless of policy configuration.
pub const MAX_SD_JWT_PROCESSING_DEPTH: usize = 128;
/// Hard ceiling applied to caller-supplied processing node budgets.
pub const MAX_SD_JWT_PROCESSING_NODES: usize = 131_072;

/// Entropy source used to generate disclosure salts and decoy digests.
pub trait SdJwtSaltSource {
    /// Produces the next salt for issuance.
    fn next_salt(&mut self) -> Result<String, SdJwtEnvelopeError>;
    /// Produces the next decoy digest for issuance.
    fn next_decoy_digest(&mut self) -> Result<String, SdJwtEnvelopeError>;
}

/// Operating-system random source for disclosure salts and decoy digests.
#[derive(Default)]
pub struct SecureRandomSaltSource {
    rng: OsSecureRandom,
}

impl SecureRandomSaltSource {
    /// Creates a salt source backed by the operating system CSPRNG.
    pub fn new() -> Self {
        SecureRandomSaltSource {
            rng: OsSecureRandom,
        }
    }
}

impl SdJwtSaltSource for SecureRandomSaltSource {
    fn next_salt(&mut self) -> Result<String, SdJwtEnvelopeError> {
        let random = generate_bytes::<DEFAULT_SALT_BYTES>(&mut self.rng, RngOutputKind::Generic)?;
        Ok(bytes_to_base64url(random.as_bytes()))
    }

    fn next_decoy_digest(&mut self) -> Result<String, SdJwtEnvelopeError> {
        let random = generate_bytes::<DECOY_DIGEST_BYTES>(&mut self.rng, RngOutputKind::Generic)?;
        Ok(bytes_to_base64url(&hash_digest(
            HashAlgorithm::Sha2_256,
            random.as_bytes(),
        )?))
    }
}

/// Strategy used to select selectively disclosable claims.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SdJwtDisclosureStrategy {
    /// Leaves every claim visible in the issuer payload.
    None,
    /// Makes each top-level claim selectively disclosable.
    TopLevel,
    /// Recursively makes object members and array elements selectively disclosable.
    AllLevels,
    /// Makes only the configured canonical JSON paths selectively disclosable.
    JsonPaths(BTreeSet<String>),
}

impl fmt::Debug for SdJwtDisclosureStrategy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => formatter.write_str("None"),
            Self::TopLevel => formatter.write_str("TopLevel"),
            Self::AllLevels => formatter.write_str("AllLevels"),
            Self::JsonPaths(_) => formatter.write_str("JsonPaths([REDACTED])"),
        }
    }
}

/// Controls decoy digest insertion during issuance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecoyPolicy {
    /// Number of decoy digests inserted into each selectively disclosable object.
    pub object_decoys: u8,
    /// Number of decoy digests inserted into each selectively disclosable array.
    pub array_decoys: u8,
}

impl DecoyPolicy {
    /// Constructs a policy with decoy generation disabled.
    pub const fn none() -> Self {
        DecoyPolicy {
            object_decoys: 0,
            array_decoys: 0,
        }
    }
}

/// Protected `typ` value written to the issuer-signed JWT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SdJwtIssuerType {
    /// Writes the `dc+sd-jwt` protected `typ` value from RFC 9901.
    DigitalCredentialSdJwt,
    /// Writes the legacy `vc+sd-jwt` protected `typ` value.
    VerifiableCredentialSdJwt,
    /// Generic `JWT` type for explicitly configured compatibility.
    Jwt,
    /// Omits the protected `typ` value.
    Omit,
}

impl SdJwtIssuerType {
    fn header_value(self) -> Option<String> {
        match self {
            SdJwtIssuerType::DigitalCredentialSdJwt => Some(DEFAULT_ISSUER_TYP.to_owned()),
            SdJwtIssuerType::VerifiableCredentialSdJwt => Some(VC_ISSUER_TYP.to_owned()),
            SdJwtIssuerType::Jwt => Some(JWT_TYP.to_owned()),
            SdJwtIssuerType::Omit => None,
        }
    }
}

/// Controls disclosure selection, decoys, and the issuer JWT type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdJwtIssuancePolicy {
    /// Claims converted into issuer-bound disclosures.
    pub disclosure_strategy: SdJwtDisclosureStrategy,
    /// Decoy digests inserted to obscure the number of real disclosures.
    pub decoys: DecoyPolicy,
    /// Protected `typ` value written to the issuer JWT.
    pub issuer_type: SdJwtIssuerType,
}

impl Default for SdJwtIssuancePolicy {
    fn default() -> Self {
        SdJwtIssuancePolicy {
            disclosure_strategy: SdJwtDisclosureStrategy::TopLevel,
            decoys: DecoyPolicy::none(),
            issuer_type: SdJwtIssuerType::DigitalCredentialSdJwt,
        }
    }
}

/// Inputs for creating an issuer-signed SD-JWT.
pub struct SdJwtIssuanceInput<'a> {
    /// Claims transformed according to `policy` before signing.
    pub claims: Value,
    /// Issuer public JWK whose parameters identify the signing key.
    pub issuer_jwk: &'a Jwk,
    /// Issuer private-key bytes used only to create the issuer signature.
    pub issuer_private_key: &'a [u8],
    /// Disclosure and protected-header policy for this issuance.
    pub policy: SdJwtIssuancePolicy,
}

impl Drop for SdJwtIssuanceInput<'_> {
    fn drop(&mut self) {
        zeroize_json_value(&mut self.claims);
    }
}
impl ZeroizeOnDrop for SdJwtIssuanceInput<'_> {}

impl fmt::Debug for SdJwtIssuanceInput<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SdJwtIssuanceInput([REDACTED])")
    }
}

/// Records one disclosure, its claim path, and its issuer-bound digest.
#[derive(PartialEq, Eq)]
pub struct DisclosureRecord {
    /// Canonical claim path associated with the disclosure.
    pub path: String,
    /// Base64url-encoded disclosure exactly as hashed by the issuer.
    pub encoded: String,
    /// Base64url digest that binds the encoded disclosure into the issuer payload.
    pub digest: String,
}

impl fmt::Debug for DisclosureRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DisclosureRecord([REDACTED])")
    }
}

impl Zeroize for DisclosureRecord {
    fn zeroize(&mut self) {
        self.path.zeroize();
        self.encoded.zeroize();
        self.digest.zeroize();
    }
}

impl Drop for DisclosureRecord {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DisclosureRecord {}

/// Issuance result containing the signed JWT, disclosures, and compact form.
#[derive(PartialEq)]
pub struct IssuedSdJwt {
    /// Claims written to the issuer-signed JWT before serialization.
    pub issuer_payload: Value,
    /// Compact issuer-signed JWT whose signature authenticates the SD-JWT payload.
    pub issuer_signed_jwt: String,
    /// Encoded disclosures carried by this SD-JWT value.
    pub disclosures: Vec<String>,
    /// Disclosure metadata produced during issuance.
    pub records: Vec<DisclosureRecord>,
    /// Canonical compact SD-JWT serialization produced by issuance.
    pub compact: String,
}

impl fmt::Debug for IssuedSdJwt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("IssuedSdJwt([REDACTED])")
    }
}

impl Zeroize for IssuedSdJwt {
    fn zeroize(&mut self) {
        zeroize_json_value(&mut self.issuer_payload);
        self.issuer_signed_jwt.zeroize();
        zeroize_strings(&mut self.disclosures);
        for record in &mut self.records {
            record.zeroize();
        }
        self.records.clear();
        self.compact.zeroize();
    }
}

impl Drop for IssuedSdJwt {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for IssuedSdJwt {}

/// Issues an SD-JWT under the supplied disclosure and protected-header policy.
pub fn issue_sd_jwt(
    input: SdJwtIssuanceInput<'_>,
    salt_source: &mut impl SdJwtSaltSource,
) -> Result<IssuedSdJwt, SdJwtEnvelopeError> {
    issue_with(&input.claims, IssuanceSettings::from(&input.policy), salt_source, |claims, header| {
        encode_signed_jwt_with_header_options(
            claims,
            input.issuer_jwk,
            input.issuer_private_key,
            header,
        )
    })
}

/// Issues an SD-JWT using a signing provider that retains custody of the key.
///
/// The issuer's public JWK supplies the algorithm and key identifier. JOSE
/// verifies the provider signature against that JWK before returning a token.
/// The signer receives the JOSE signing input and returns a signature in the
/// crypto backend format (DER for P-256). The consumed claims are wiped on
/// success or failure. Use [`SecureRandomSaltSource`] for credential issuance.
///
/// # Errors
///
/// Returns [`SdJwtEnvelopeError`] for invalid claims or policy, unavailable
/// entropy, signing failures, or compact encoding limits.
pub fn issue_sd_jwt_with_signer(
    claims: Value,
    issuer_jwk: &Jwk,
    signer: &dyn Signer,
    policy: &SdJwtIssuancePolicy,
    salt_source: &mut impl SdJwtSaltSource,
) -> Result<IssuedSdJwt, SdJwtEnvelopeError> {
    let claims = JsonOwner::new(claims);
    issue_with(&claims, IssuanceSettings::from(policy), salt_source, |claims, header| {
        encode_signed_jwt_with_signer_and_header_options(claims, issuer_jwk, signer, header)
    })
}

#[derive(Clone, Copy)]
enum IssuanceSelection<'a> {
    Legacy(&'a SdJwtDisclosureStrategy),
    Configured(&'a BTreeSet<GuardedDigest>),
}

#[derive(Clone, Copy)]
struct IssuanceSettings<'a> {
    selection: IssuanceSelection<'a>,
    decoys: DecoyPolicy,
    issuer_type: SdJwtIssuerType,
}

impl<'a> From<&'a SdJwtIssuancePolicy> for IssuanceSettings<'a> {
    fn from(policy: &'a SdJwtIssuancePolicy) -> Self {
        Self {
            selection: IssuanceSelection::Legacy(&policy.disclosure_strategy),
            decoys: policy.decoys,
            issuer_type: policy.issuer_type,
        }
    }
}

impl IssuanceSelection<'_> {
    fn check(self) -> Result<(), SdJwtEnvelopeError> {
        if let Self::Legacy(strategy) = self {
            validate_disclosure_strategy(strategy)?;
        }
        Ok(())
    }

    fn root(self) -> &'static str {
        match self {
            Self::Legacy(_) => "$",
            Self::Configured(_) => "",
        }
    }

    fn matches(self, path: &str, direct_root_member: bool) -> bool {
        match self {
            Self::Legacy(strategy) => should_disclose(path, direct_root_member, strategy),
            Self::Configured(paths) => paths.contains(path),
        }
    }

    fn complete(self, matched: &BTreeSet<GuardedDigest>) -> bool {
        match self {
            Self::Legacy(SdJwtDisclosureStrategy::JsonPaths(paths)) => {
                paths.len() == matched.len() && paths.iter().all(|path| matched.contains(path.as_str()))
            }
            Self::Legacy(_) => true,
            Self::Configured(paths) => paths == matched,
        }
    }
}

fn issue_with(
    claims: &Value,
    policy: IssuanceSettings<'_>,
    salt_source: &mut impl SdJwtSaltSource,
    sign: impl FnOnce(&LegacyJsonValue, &JwtHeaderEncodeOptions) -> Result<String, JwtError>,
) -> Result<IssuedSdJwt, SdJwtEnvelopeError> {
    if !claims.is_object() {
        return Err(SdJwtEnvelopeError::InvalidIssuanceInput);
    }
    if matches!(
        policy.issuer_type,
        SdJwtIssuerType::DigitalCredentialSdJwt | SdJwtIssuerType::VerifiableCredentialSdJwt
    ) && crate::credential_types::project_types(claims).is_err()
    {
        // The verifier requires `vct` for both SD-JWT VC media types. Reject at
        // issuance so the default API cannot create a credential that its own
        // verification policy necessarily rejects.
        return Err(SdJwtEnvelopeError::InvalidIssuanceInput);
    }

    policy.selection.check()?;
    let mut records = Vec::new();
    let mut matched_paths = BTreeSet::new();
    let mut issuer_payload = JsonOwner::new(transform_value(
        claims,
        policy.selection.root(),
        true,
        policy,
        salt_source,
        &mut records,
        &mut matched_paths,
    )?);
    if !policy.selection.complete(&matched_paths) {
        return Err(SdJwtEnvelopeError::DisclosurePathNotFound);
    }
    let mut disclosures = Zeroizing::new(
        records
            .iter()
            .map(|record| record.encoded.clone())
            .collect::<Vec<String>>(),
    );
    // Reject an inadmissible disclosure set before requesting a signature from
    // a provider whose quota or audit state may change on each request.
    crate::compact::validate_disclosures(&disclosures)?;
    let mut issuer_signed_jwt = Zeroizing::new(sign(
        &LegacyJsonValue::from_json_value(&issuer_payload),
        &JwtHeaderEncodeOptions::new(policy.issuer_type.header_value()),
    )?);
    let compact = serialize_sd_jwt_compact(&issuer_signed_jwt, &disclosures)?;

    Ok(IssuedSdJwt {
        issuer_payload: issuer_payload.take(),
        issuer_signed_jwt: core::mem::take(&mut issuer_signed_jwt),
        disclosures: core::mem::take(&mut disclosures),
        records,
        compact,
    })
}
