// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::cbor::general::{Frame, MajorType};
use reallyme_cose::containers::{CertificateValidator, SignatureSuite};
use reallyme_cose::CoseSignatureAlgorithm;
use zeroize::Zeroizing;

use super::{
    authenticate_certificate_cwt::{authenticate, ListKind},
    certificate_list_model::{
        RetrievedStatusCwt, RevocationStatus, VerifiedIdentifierList, MAX_IDENTIFIER_LIST_ENTRIES,
        MAX_IDENTIFIER_LIST_IDENTIFIER_BYTES, MAX_IDENTIFIER_LIST_METADATA_ENTRIES,
    },
    check_freshness::check_certificate_freshness,
    model::{TokenStatusListError, TokenStatusListFreshnessPolicy, TokenStatusListInvalidReason},
    read_certificate_cwt::{
        self as read, integer_member, invalid, text_member, IDENTIFIER_LIST, STATUS_LIST,
    },
};

/// Verify an identifier-list CWT with protected x5chain and deployment trust.
/// Requires tagged Sign1, the exact algorithm and identifier-list protected media
/// type, mandatory exp and a bounded identifiers map. Status-list claim 65533 is
/// forbidden. The resolver has the same trust responsibilities as the status-list API.
pub fn verify_identifier_list_cwt_with_x5chain<'a>(
    input: impl Into<RetrievedStatusCwt<'a>>,
    expected_algorithm: CoseSignatureAlgorithm,
    certificate_path_resolver: impl FnOnce(&[Vec<u8>], u64) -> Option<Zeroizing<Vec<u8>>>,
    expected_identifier_list_uri: &str,
    now_unix: u64,
    freshness: TokenStatusListFreshnessPolicy,
) -> Result<VerifiedIdentifierList, TokenStatusListError> {
    let payload = authenticate(
        input.into().bytes()?,
        ListKind::Identifier,
        expected_algorithm,
        certificate_path_resolver,
        now_unix,
    )?;
    verify_payload(payload, expected_identifier_list_uri, now_unix, freshness)
}

/// Verify a certificate-backed identifier CWT under one explicit ISO signature suite.
///
/// Supports ES256/P-256, ES384/P-384 and ES512/P-521 without inferring a curve
/// from a legacy registration. The certificate validator must authenticate the
/// original leaf-first path, purpose and validity at `now_unix`, and bind the
/// selected original leaf DER to its effective validated key and suite. COSE
/// checks that selection against the received protected chain and exact suite.
/// All retrieval, media-type, claims, expiry and freshness gates are retained.
pub fn verify_identifier_list_cwt_with_x5chain_and_suite<'a>(
    input: impl Into<RetrievedStatusCwt<'a>>,
    expected_suite: SignatureSuite,
    certificate_validator: &dyn CertificateValidator,
    expected_identifier_list_uri: &str,
    now_unix: u64,
    freshness: TokenStatusListFreshnessPolicy,
) -> Result<VerifiedIdentifierList, TokenStatusListError> {
    let payload = super::authenticate_certificate_cwt_with_suite::authenticate(
        input.into().bytes()?,
        ListKind::Identifier,
        expected_suite,
        certificate_validator,
    )?;
    verify_payload(payload, expected_identifier_list_uri, now_unix, freshness)
}

fn verify_payload(
    payload: Zeroizing<Vec<u8>>,
    expected_identifier_list_uri: &str,
    now_unix: u64,
    freshness: TokenStatusListFreshnessPolicy,
) -> Result<VerifiedIdentifierList, TokenStatusListError> {
    let (subject, time, count) = {
        let root = read::payload(&payload)?;
        let (subject, time) = read::common(&root, expected_identifier_list_uri)?;
        let identifiers = identifiers(&root)?;
        let count = validate_identifiers(&identifiers)?;
        (subject, time, count)
    };
    check_certificate_freshness(
        time.issued_at,
        time.expires_at,
        time.ttl,
        now_unix,
        freshness,
    )?;
    Ok(VerifiedIdentifierList {
        payload,
        subject,
        issued_at: time.issued_at,
        expires_at: time.expires_at,
        ttl: time.ttl,
        identifier_count: count,
    })
}

fn identifiers<'a>(root: &Frame<'a>) -> Result<Frame<'a>, TokenStatusListError> {
    if integer_member(root, STATUS_LIST)?.is_some() {
        return Err(invalid());
    }
    let claim = integer_member(root, IDENTIFIER_LIST)?.ok_or_else(invalid)?;
    if claim.header().major_type() != MajorType::Map {
        return Err(invalid());
    }
    // DIS 12.3.6.4 reserves text-labelled extensions. The exact payload owner
    // retains them as authenticated data, without granting retrieval authority.
    let mut members = claim.children().map_err(|_| invalid())?;
    while let Some(key) = members.next() {
        let key = key.map_err(|_| invalid())?;
        let name = read::text(&key, super::model::MAX_STATUS_URI_BYTES)?;
        let value = members.next().ok_or_else(invalid)?.map_err(|_| invalid())?;
        if name.as_str() == "aggregation_uri" {
            let _ = read::text(&value, super::model::MAX_STATUS_URI_BYTES)?;
        }
    }
    text_member(&claim, "identifiers")?.ok_or_else(invalid)
}

fn validate_identifiers(map: &Frame<'_>) -> Result<usize, TokenStatusListError> {
    if map.header().major_type() != MajorType::Map {
        return Err(invalid());
    }
    let mut count = 0_usize;
    let mut fields = map.children().map_err(|_| invalid())?;
    while let Some(identifier) = fields.next() {
        let identifier = identifier.map_err(|_| invalid())?;
        let value = fields.next().ok_or_else(invalid)?.map_err(|_| invalid())?;
        let identifier = read::bytes(&identifier, MAX_IDENTIFIER_LIST_IDENTIFIER_BYTES)?;
        if identifier.is_empty() || value.header().major_type() != MajorType::Map {
            return Err(invalid());
        }
        count = count.checked_add(1).ok_or_else(invalid)?;
        if count > MAX_IDENTIFIER_LIST_ENTRIES {
            return Err(invalid());
        }
        let mut metadata_count = 0_usize;
        let mut metadata = value.children().map_err(|_| invalid())?;
        while let Some(key) = metadata.next() {
            let key = key.map_err(|_| invalid())?;
            if !matches!(
                key.header().major_type(),
                MajorType::Unsigned | MajorType::Negative | MajorType::Text
            ) {
                return Err(invalid());
            }
            let _ = metadata
                .next()
                .ok_or_else(invalid)?
                .map_err(|_| invalid())?;
            metadata_count = metadata_count.checked_add(1).ok_or_else(invalid)?;
            if metadata_count > MAX_IDENTIFIER_LIST_METADATA_ENTRIES {
                return Err(invalid());
            }
        }
    }
    Ok(count)
}

pub(super) fn identifier_status(
    payload: &[u8],
    requested: &[u8],
) -> Result<RevocationStatus, TokenStatusListError> {
    if requested.is_empty() || requested.len() > MAX_IDENTIFIER_LIST_IDENTIFIER_BYTES {
        return Err(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidIdentifier,
        ));
    }
    let root = read::payload(payload)?;
    let identifiers = identifiers(&root)?;
    let mut fields = identifiers.children().map_err(|_| invalid())?;
    while let Some(identifier) = fields.next() {
        let identifier = identifier.map_err(|_| invalid())?;
        let _ = fields.next().ok_or_else(invalid)?.map_err(|_| invalid())?;
        if read::bytes(&identifier, MAX_IDENTIFIER_LIST_IDENTIFIER_BYTES)?.as_slice() == requested {
            return Ok(RevocationStatus::Revoked);
        }
    }
    Ok(RevocationStatus::Active)
}
