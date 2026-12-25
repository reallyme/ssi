// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{DecodeOptions, EnumValue, Message};
use reallyme_ssi_proto::generated::proto::identity::replay::v1::{
    replay_protection_request::Operation, replay_protection_result::Outcome, ReplayCheckOutcome,
    ReplayNamespace, ReplayProtectionRequest, ReplayProtectionResult, ReplayPurgeOutcome,
    ReplayRecordOutcome,
};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

use crate::store::{validate_key, MAX_SINGLE_USE_KEY_BYTES};
use crate::{SingleUseError, SingleUseNamespace, SingleUseStore};

const REQUEST_PROTOBUF_OVERHEAD_BYTES: usize = 64;
include!("generated/replay_boundary_api.rs");

const REQUEST_RECURSION_LIMIT: u32 = 4;
// Each result carries exactly one enum with a small field number and value.
const RESULT_BUFFER_BYTES: usize = 16;

include!("generated/replay_models_api.rs");

impl From<ReplayProtectionError> for IdentityCoreErrorReason {
    fn from(error: ReplayProtectionError) -> Self {
        match error {
            ReplayProtectionError::InputTooLarge => Self::ResourceLimitExceeded,
            ReplayProtectionError::InvalidEncoding => Self::InvalidEncoding,
            ReplayProtectionError::MissingOperation | ReplayProtectionError::InvalidNamespace => {
                Self::InvalidInput
            }
            ReplayProtectionError::Store(reason) => reason.into(),
            ReplayProtectionError::EncodeFailed => Self::SerializationFailed,
        }
    }
}

include!("generated/replay_methods_api.rs");

fn execute_replay_protection_impl(
    store: &dyn SingleUseStore,
    request: &ReplayProtectionRequest,
) -> Result<ReplayProtectionResult, ReplayProtectionError> {
    let operation = request
        .operation
        .as_ref()
        .ok_or(ReplayProtectionError::MissingOperation)?;
    let outcome = match operation {
        Operation::Check(check) => {
            let namespace = replay_namespace(check.namespace)?;
            validate_key(check.value.as_str())?;
            let outcome = match store.consume(namespace, check.value.as_str()) {
                Ok(()) => ReplayCheckOutcome::Consumed,
                Err(SingleUseError::Rejected) => ReplayCheckOutcome::Rejected,
                Err(error) => return Err(error.into()),
            };
            Outcome::Check(outcome.into())
        }
        Operation::Record(record) => {
            let namespace = replay_namespace(record.namespace)?;
            validate_key(record.value.as_str())?;
            if record.expires_at_unix == 0 {
                return Err(SingleUseError::InvalidExpiry.into());
            }
            let outcome =
                match store.record_once(namespace, record.value.as_str(), record.expires_at_unix) {
                    Ok(()) => ReplayRecordOutcome::Recorded,
                    Err(SingleUseError::Rejected) => ReplayRecordOutcome::Rejected,
                    Err(error) => return Err(error.into()),
                };
            Outcome::Record(outcome.into())
        }
        Operation::Purge(_) => {
            store.prune()?;
            Outcome::Purge(ReplayPurgeOutcome::Pruned.into())
        }
    };
    Ok(ReplayProtectionResult::default().with_outcome(outcome))
}

fn execute_replay_protection_protobuf_impl(
    store: &dyn SingleUseStore,
    input: &[u8],
) -> Result<Vec<u8>, ReplayProtectionError> {
    if input.len() > MAX_REPLAY_PROTECTION_REQUEST_BYTES {
        return Err(ReplayProtectionError::InputTooLarge);
    }
    let request = DecodeOptions::new()
        .with_max_message_size(MAX_REPLAY_PROTECTION_REQUEST_BYTES)
        .with_recursion_limit(REQUEST_RECURSION_LIMIT)
        .reject_unknown_fields()
        .decode_from_slice(input)
        .map_err(|_| ReplayProtectionError::InvalidEncoding)?;

    // Reserve the scalar result before dispatch so an allocation failure
    // cannot consume a value or record a key without returning its outcome.
    let mut output = Vec::new();
    output
        .try_reserve_exact(RESULT_BUFFER_BYTES)
        .map_err(|_| ReplayProtectionError::EncodeFailed)?;
    execute_replay_protection(store, &request)?
        .try_encode(&mut output)
        .map_err(|_| ReplayProtectionError::EncodeFailed)?;
    Ok(output)
}

fn replay_namespace(
    namespace: EnumValue<ReplayNamespace>,
) -> Result<SingleUseNamespace, ReplayProtectionError> {
    match namespace.as_known() {
        Some(ReplayNamespace::Dpop) => Ok(SingleUseNamespace::Dpop),
        Some(ReplayNamespace::WalletAttestation) => Ok(SingleUseNamespace::WalletAttestation),
        Some(ReplayNamespace::OpenId4VciCredentialNonce) => {
            Ok(SingleUseNamespace::OpenId4VciCredentialNonce)
        }
        Some(ReplayNamespace::OpenId4VpRequestNonce) => {
            Ok(SingleUseNamespace::OpenId4VpRequestNonce)
        }
        Some(ReplayNamespace::Application) => Ok(SingleUseNamespace::Application),
        Some(ReplayNamespace::Unspecified) | None => Err(ReplayProtectionError::InvalidNamespace),
    }
}
