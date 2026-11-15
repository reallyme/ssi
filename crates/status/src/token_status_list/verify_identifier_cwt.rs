// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::cbor::general::{Frame, MajorType};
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
    read::text_members_only(&claim, &["identifiers"])?;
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
            let _ = key.map_err(|_| invalid())?;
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
