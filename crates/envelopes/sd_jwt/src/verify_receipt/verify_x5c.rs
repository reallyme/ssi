// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_crypto::jwk::{p256_public_key_to_jwk, Jwk, JwkOptions};
use zeroize::Zeroizing;

use super::{
    parse_sd_jwt_issuer_x5c, validate_policy, verify_bound_sd_jwt_credential,
    BoundCredentialVerificationPolicy, VerifiedSdJwtCredential, VerifiedSdJwtReceipt,
};
use crate::signing_jwk::{key_failure, protect_jwk, public_key_bytes};
use crate::{
    SdJwtCredentialVerificationPolicy, SdJwtEnvelopeError, SdJwtReceiptVerificationPolicy,
};

/// Verifies an SD-JWT issuance receipt whose issuer key is authenticated by an
/// `x5c` protected-header chain.
///
/// The resolver must perform full X.509 path/profile/time validation against
/// deployment-controlled trust anchors, including binding the end-entity
/// certificate identity to `policy.expected_issuer`, before returning the leaf
/// P-256 SEC1 public key. The presented chain is never treated as a trust
/// source. The issuer-signed payload must also carry the exact expected `iss`.
pub fn verify_sd_jwt_receipt_with_x5c(
    compact: &str,
    policy: &SdJwtReceiptVerificationPolicy<'_>,
    certificate_path_resolver: impl FnOnce(&[Vec<u8>]) -> Option<Vec<u8>>,
) -> Result<VerifiedSdJwtReceipt, SdJwtEnvelopeError> {
    let policy = BoundCredentialVerificationPolicy::from(policy);
    verify_bound_sd_jwt_credential_with_x5c(compact, policy, |chain| {
        resolve_p256_issuer(chain, certificate_path_resolver)
    })
}

/// Verifies a stored SD-JWT credential using its authenticated `x5c` chain.
///
/// The resolver must perform complete X.509 path, profile, and time validation
/// against deployment-controlled trust anchors, including binding the
/// end-entity certificate identity to `policy.expected_issuer`, before
/// returning the leaf P-256 SEC1 public key. By default, the issuer-signed
/// payload must also carry the exact expected `iss`. Draft SD-JWT VC permits
/// callers to opt into an absent `iss` when the authenticated leaf certificate
/// conveys the issuer identity; a present `iss` always remains exact-match.
pub fn verify_sd_jwt_credential_with_x5c(
    compact: &str,
    policy: &SdJwtCredentialVerificationPolicy<'_>,
    certificate_path_resolver: impl FnOnce(&[Vec<u8>]) -> Option<Vec<u8>>,
) -> Result<VerifiedSdJwtCredential, SdJwtEnvelopeError> {
    let policy = BoundCredentialVerificationPolicy::from(policy);
    verify_bound_sd_jwt_credential_with_x5c(compact, policy, |chain| {
        resolve_p256_issuer(chain, certificate_path_resolver)
    })
}

/// Verifies an SD-JWT issuance receipt using the public JWK of its authenticated
/// `x5c` leaf certificate.
///
/// The resolver validates the exact leaf-first chain against trusted anchors and
/// checks issuer identity, certificate profile, time, and revocation. It derives
/// the JWK and its algorithm from the authenticated leaf and deployment policy.
/// JOSE checks that the JWK authorizes the protected JWT algorithm.
pub fn verify_sd_jwt_receipt_with_x5c_jwk(
    compact: &str,
    policy: &SdJwtReceiptVerificationPolicy<'_>,
    certificate_path_resolver: impl FnOnce(&[Vec<u8>]) -> Option<Jwk>,
) -> Result<VerifiedSdJwtReceipt, SdJwtEnvelopeError> {
    let policy = BoundCredentialVerificationPolicy::from(policy);
    verify_bound_sd_jwt_credential_with_x5c(compact, policy, |chain| {
        certificate_path_resolver(chain).ok_or(SdJwtEnvelopeError::InvalidIssuerJwt)
    })
}

/// Verifies a stored SD-JWT credential using the public JWK of its authenticated
/// `x5c` leaf certificate.
///
/// The resolver is subject to the same trust contract as
/// [`verify_sd_jwt_receipt_with_x5c_jwk`]. The stored credential policy controls
/// whether an authenticated leaf certificate can supply an absent `iss`.
pub fn verify_sd_jwt_credential_with_x5c_jwk(
    compact: &str,
    policy: &SdJwtCredentialVerificationPolicy<'_>,
    certificate_path_resolver: impl FnOnce(&[Vec<u8>]) -> Option<Jwk>,
) -> Result<VerifiedSdJwtCredential, SdJwtEnvelopeError> {
    let policy = BoundCredentialVerificationPolicy::from(policy);
    verify_bound_sd_jwt_credential_with_x5c(compact, policy, |chain| {
        certificate_path_resolver(chain).ok_or(SdJwtEnvelopeError::InvalidIssuerJwt)
    })
}

fn verify_bound_sd_jwt_credential_with_x5c(
    compact: &str,
    mut policy: BoundCredentialVerificationPolicy<'_>,
    certificate_path_resolver: impl FnOnce(&[Vec<u8>]) -> Result<Jwk, SdJwtEnvelopeError>,
) -> Result<VerifiedSdJwtCredential, SdJwtEnvelopeError> {
    validate_policy(&policy)?;
    let certificate_chain = Zeroizing::new(parse_sd_jwt_issuer_x5c(compact)?);
    let issuer_jwk = protect_jwk(
        certificate_path_resolver(&certificate_chain)?,
        SdJwtEnvelopeError::InvalidIssuerJwt,
    )?;
    // Derive verification bytes from the same authenticated JWK that selects
    // the algorithm. This canonicalizes encodings such as X.509 SEC1 points.
    let issuer_public_key =
        public_key_bytes(issuer_jwk.as_jwk(), SdJwtEnvelopeError::InvalidIssuerJwt)?;
    policy.issuer_allow_embedded_key_header = true;
    verify_bound_sd_jwt_credential(compact, issuer_jwk.as_jwk(), &issuer_public_key, &policy)
}

fn resolve_p256_issuer(
    chain: &[Vec<u8>],
    certificate_path_resolver: impl FnOnce(&[Vec<u8>]) -> Option<Vec<u8>>,
) -> Result<Jwk, SdJwtEnvelopeError> {
    let public_key = Zeroizing::new(
        certificate_path_resolver(chain).ok_or(SdJwtEnvelopeError::InvalidIssuerJwt)?,
    );
    let jwk = p256_public_key_to_jwk(
        &public_key,
        JwkOptions {
            alg: true,
            use_sig: true,
            use_enc: false,
            kid: None,
        },
    )
    .map_err(|error| key_failure(error, SdJwtEnvelopeError::InvalidIssuerJwt))?;
    Ok(Jwk::Ec(jwk))
}
