// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_cose::containers::{CertificateValidator, SignatureSuite};
use reallyme_cose::CoseSignatureAlgorithm;
use zeroize::Zeroizing;

use super::{
    authenticate_certificate_cwt::{authenticate, ListKind},
    certificate_list_model::RetrievedStatusCwt,
    check_freshness::check_certificate_freshness,
    issue_jwt::validate_claims_with_compressed,
    model::{
        TokenStatusBits, TokenStatusListClaims, TokenStatusListError,
        TokenStatusListFreshnessPolicy, TokenStatusListInvalidReason, TokenStatusListPayload,
        TokenStatusListProfile, VerifiedTokenStatusList, MAX_COMPRESSED_STATUS_BYTES,
    },
    read_certificate_cwt::{
        self as read, integer_member, invalid, text_member, unsigned, IDENTIFIER_LIST, STATUS_LIST,
    },
};

/// Verify an ISO mdoc status-list CWT against deployment-controlled X.509 trust.
///
/// Requires tagged Sign1, protected x5chain, the exact requested algorithm and
/// protected media type, mandatory exp, and an authenticated one-bit status list.
/// The resolver validates the leaf-first path, purpose and time and returns only
/// the authenticated leaf key in a protected owner. It must not trust the presented
/// path as an anchor. Retrieval remains with the caller; Unavailable fails closed.
pub fn verify_token_status_list_cwt_with_x5chain<'a>(
    input: impl Into<RetrievedStatusCwt<'a>>,
    expected_algorithm: CoseSignatureAlgorithm,
    certificate_path_resolver: impl FnOnce(&[Vec<u8>], u64) -> Option<Zeroizing<Vec<u8>>>,
    expected_status_list_uri: &str,
    now_unix: u64,
    freshness: TokenStatusListFreshnessPolicy,
) -> Result<VerifiedTokenStatusList, TokenStatusListError> {
    let signed_payload = authenticate(
        input.into().bytes()?,
        ListKind::Status,
        expected_algorithm,
        certificate_path_resolver,
        now_unix,
    )?;
    verify_payload(
        signed_payload,
        expected_status_list_uri,
        now_unix,
        freshness,
    )
}

/// Verify a certificate-backed status CWT under one explicit ISO signature suite.
///
/// Supports ES256/P-256, ES384/P-384 and ES512/P-521. The certificate validator
/// must validate the original path, purpose and validity at `now_unix`, and
/// bind its selected original leaf DER to the effective validated key and suite.
/// Shared COSE verification checks the exact wire registration, key curve and
/// protected certificate binding. Requires tag 18, attached content, protected
/// media type, matching publication URI, mandatory expiry and a fresh one-bit list.
pub fn verify_token_status_list_cwt_with_x5chain_and_suite<'a>(
    input: impl Into<RetrievedStatusCwt<'a>>,
    expected_suite: SignatureSuite,
    certificate_validator: &dyn CertificateValidator,
    expected_status_list_uri: &str,
    now_unix: u64,
    freshness: TokenStatusListFreshnessPolicy,
) -> Result<VerifiedTokenStatusList, TokenStatusListError> {
    let signed_payload = super::authenticate_certificate_cwt_with_suite::authenticate(
        input.into().bytes()?,
        ListKind::Status,
        expected_suite,
        certificate_validator,
    )?;
    verify_payload(
        signed_payload,
        expected_status_list_uri,
        now_unix,
        freshness,
    )
}

fn verify_payload(
    signed_payload: Zeroizing<Vec<u8>>,
    expected_status_list_uri: &str,
    now_unix: u64,
    freshness: TokenStatusListFreshnessPolicy,
) -> Result<VerifiedTokenStatusList, TokenStatusListError> {
    let root = read::payload(&signed_payload)?;
    if integer_member(&root, IDENTIFIER_LIST)?.is_some() {
        return Err(invalid());
    }
    let (subject, time) = read::common(&root, expected_status_list_uri)?;
    let status = integer_member(&root, STATUS_LIST)?.ok_or_else(invalid)?;
    read::text_members_only(&status, &["bits", "lst", "aggregation_uri"])?;
    let width = unsigned(&text_member(&status, "bits")?.ok_or_else(invalid)?)?;
    if width != u64::from(TokenStatusBits::One.width()) {
        return Err(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidBits,
        ));
    }
    let compressed = read::bytes(
        &text_member(&status, "lst")?.ok_or_else(invalid)?,
        MAX_COMPRESSED_STATUS_BYTES,
    )?;
    let aggregation_uri = text_member(&status, "aggregation_uri")?
        .as_ref()
        .map(|value| read::text(value, super::model::MAX_STATUS_URI_BYTES))
        .transpose()?;
    // Install the receipt's destruction owner before copying identifying claims
    // or allocating decompressed bytes. Every subsequent failure clears it.
    let mut verified = VerifiedTokenStatusList {
        claims: TokenStatusListClaims {
            profile: TokenStatusListProfile::IetfDraft21,
            sub: subject.to_string(),
            iat: time.issued_at,
            exp: Some(time.expires_at),
            ttl: time.ttl,
            status_list: TokenStatusListPayload {
                bits: TokenStatusBits::One.width(),
                lst: String::new(),
                aggregation_uri: aggregation_uri.as_ref().map(|uri| uri.to_string()),
            },
        },
        packed_statuses: Vec::new(),
    };
    verified.claims.status_list.lst = reallyme_codec::base64url::bytes_to_base64url(&compressed);
    let mut packed = validate_claims_with_compressed(&verified.claims, &compressed)?;
    verified.packed_statuses = core::mem::take(&mut *packed);
    check_certificate_freshness(
        time.issued_at,
        time.expires_at,
        time.ttl,
        now_unix,
        freshness,
    )?;
    Ok(verified)
}
