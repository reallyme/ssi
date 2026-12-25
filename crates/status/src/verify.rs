// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    status_list_signing_payload, CredentialStatusError, CredentialStatusInvalidReason, StatusList,
    StatusListAlgorithm, StatusPurpose,
};

include!("generated/verify_symbols_api.rs");

include!("generated/verify_models_api.rs");

impl Default for StatusListFreshnessPolicy {
    fn default() -> Self {
        Self {
            max_age_secs: DEFAULT_STATUS_LIST_MAX_AGE_SECS,
        }
    }
}

include!("generated/verify_providers_api.rs");

include!("generated/verify_operations_api.rs");

fn validate_status_list_impl(list: &StatusList) -> Result<(), CredentialStatusError> {
    if list.issuer.trim().is_empty() {
        return Err(CredentialStatusError::InvalidInput(
            CredentialStatusInvalidReason::EmptyIssuer,
        ));
    }
    if list.length == 0 {
        return Err(CredentialStatusError::InvalidInput(
            CredentialStatusInvalidReason::InvalidLength,
        ));
    }
    if list.length > MAX_STATUS_LIST_ENTRIES {
        return Err(CredentialStatusError::InvalidInput(
            CredentialStatusInvalidReason::TooLarge,
        ));
    }
    if list.issued_at == 0 || list.next_update == 0 || list.issued_at >= list.next_update {
        return Err(CredentialStatusError::InvalidInput(
            CredentialStatusInvalidReason::InvalidTimeWindow,
        ));
    }
    if !matches!(
        list.purpose,
        StatusPurpose::Revocation | StatusPurpose::Suspension
    ) {
        return Err(CredentialStatusError::InvalidInput(
            CredentialStatusInvalidReason::UnsupportedPurpose,
        ));
    }
    let required_bytes = required_status_bytes(list.length)?;
    if list.encoded_list.len() != required_bytes {
        return Err(CredentialStatusError::InvalidInput(
            CredentialStatusInvalidReason::InvalidEncodedList,
        ));
    }
    if list.signature.sig_bytes.is_empty() {
        return Err(CredentialStatusError::InvalidInput(
            CredentialStatusInvalidReason::InvalidSignatureMetadata,
        ));
    }
    if !matches!(
        list.signature.alg,
        StatusListAlgorithm::Ed25519 | StatusListAlgorithm::P256 | StatusListAlgorithm::Secp256k1
    ) {
        return Err(CredentialStatusError::InvalidInput(
            CredentialStatusInvalidReason::InvalidSignatureMetadata,
        ));
    }

    Ok(())
}

include!("generated/verify_methods_api.rs");

fn verify_status_impl(
    list: &StatusList,
    index: u64,
    now_unix: u64,
    verifier: &dyn StatusListVerifier,
) -> Result<(), CredentialStatusError> {
    verify_status_with_policy(
        list,
        index,
        now_unix,
        StatusListFreshnessPolicy::default(),
        verifier,
    )
}

fn verify_status_with_policy_impl(
    list: &StatusList,
    index: u64,
    now_unix: u64,
    freshness: StatusListFreshnessPolicy,
    verifier: &dyn StatusListVerifier,
) -> Result<(), CredentialStatusError> {
    verify_status_list_authenticity_with_policy(list, now_unix, freshness, verifier)?;
    evaluate_status_entry(list, index)
}

fn evaluate_status_entry(list: &StatusList, index: u64) -> Result<(), CredentialStatusError> {
    let bit_set = status_bit(list, index)?;
    match list.purpose {
        StatusPurpose::Revocation if bit_set => Err(CredentialStatusError::Revoked),
        StatusPurpose::Suspension if bit_set => Err(CredentialStatusError::Suspended),
        _ => Ok(()),
    }
}

fn verify_status_list_authenticity_with_policy_impl(
    list: &StatusList,
    now_unix: u64,
    freshness: StatusListFreshnessPolicy,
    verifier: &dyn StatusListVerifier,
) -> Result<(), CredentialStatusError> {
    validate_status_list(list)?;
    if freshness.max_age_secs == 0 {
        return Err(CredentialStatusError::InvalidInput(
            CredentialStatusInvalidReason::InvalidTimeWindow,
        ));
    }
    if now_unix < list.issued_at {
        return Err(CredentialStatusError::NotYetValid);
    }
    let local_expiry = list.issued_at.checked_add(freshness.max_age_secs).ok_or(
        CredentialStatusError::InvalidInput(CredentialStatusInvalidReason::InvalidTimeWindow),
    )?;
    if now_unix >= local_expiry || now_unix >= list.next_update {
        return Err(CredentialStatusError::Expired);
    }
    let payload = status_list_signing_payload(list)?;
    verifier.verify_status_list(
        list.issuer.as_str(),
        list.signature.alg,
        payload.as_slice(),
        list.signature.sig_bytes.as_slice(),
    )?;

    Ok(())
}

/// Return whether a status bit is set after bounds validation.
pub(crate) fn status_bit(list: &StatusList, index: u64) -> Result<bool, CredentialStatusError> {
    if index >= list.length {
        return Err(CredentialStatusError::InvalidInput(
            CredentialStatusInvalidReason::InvalidIndex,
        ));
    }
    let byte_index_u64 = index
        .checked_div(8)
        .ok_or(CredentialStatusError::InvalidInput(
            CredentialStatusInvalidReason::InvalidIndex,
        ))?;
    let byte_index = usize::try_from(byte_index_u64).map_err(|_| {
        CredentialStatusError::InvalidInput(CredentialStatusInvalidReason::InvalidIndex)
    })?;
    let bit_index = u8::try_from(index % 8).map_err(|_| {
        CredentialStatusError::InvalidInput(CredentialStatusInvalidReason::InvalidIndex)
    })?;
    let byte = list.encoded_list.get(byte_index).ok_or({
        CredentialStatusError::InvalidInput(CredentialStatusInvalidReason::InvalidEncodedList)
    })?;

    Ok((byte >> bit_index) & 1_u8 == 1_u8)
}

fn required_status_bytes(length: u64) -> Result<usize, CredentialStatusError> {
    let adjusted = length
        .checked_add(7)
        .ok_or(CredentialStatusError::InvalidInput(
            CredentialStatusInvalidReason::InvalidLength,
        ))?;
    let bytes = adjusted
        .checked_div(8)
        .ok_or(CredentialStatusError::InvalidInput(
            CredentialStatusInvalidReason::InvalidLength,
        ))?;
    usize::try_from(bytes).map_err(|_| {
        CredentialStatusError::InvalidInput(CredentialStatusInvalidReason::InvalidLength)
    })
}

#[cfg(kani)]
#[path = "verify/entry_proof_tests.rs"]
mod entry_proof_tests;
