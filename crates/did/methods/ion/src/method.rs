// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

const DID_ION_PREFIX: &str = "did:ion:";
const MAX_DID_BYTES: usize = 24_000;
const TEST_NETWORK: &str = "test";

include!("generated/method_models_api.rs");

impl DidIonError {
    pub(crate) const fn new(reason: DidIonErrorReason) -> Self {
        Self { reason }
    }
}

impl From<DidIonErrorReason> for IdentityCoreErrorReason {
    fn from(reason: DidIonErrorReason) -> Self {
        match reason {
            DidIonErrorReason::InvalidPrefix => Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_PREFIX,
            DidIonErrorReason::EmptySuffix => Self::IDENTITY_CORE_ERROR_REASON_DID_EMPTY_IDENTIFIER,
            DidIonErrorReason::UnsupportedNetwork => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_UNSUPPORTED_NETWORK
            }
            DidIonErrorReason::InvalidSuffix | DidIonErrorReason::InvalidLongFormSuffixData => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_INVALID_BASE64URL
            }
            DidIonErrorReason::TooLarge
            | DidIonErrorReason::InvalidInitialState
            | DidIonErrorReason::SuffixMismatch
            | DidIonErrorReason::DeltaHashMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_INVALID_ENCODING
            }
            DidIonErrorReason::UnexpectedSegment => {
                Self::IDENTITY_CORE_ERROR_REASON_DID_UNEXPECTED_SEGMENT
            }
        }
    }
}

impl From<DidIonError> for IdentityCoreErrorReason {
    fn from(error: DidIonError) -> Self {
        error.reason.into()
    }
}

#[cfg(test)]
#[path = "lib_proto_error_tests.rs"]
mod proto_error_tests;

include!("generated/method_operations_api.rs");

fn generate_did_ion_impl(network: IonNetwork, did_suffix: &str) -> Result<String, DidIonError> {
    crate::validate_initial_state::validate_suffix(did_suffix)?;

    match network {
        IonNetwork::Mainnet => Ok(format!("{DID_ION_PREFIX}{did_suffix}")),
        IonNetwork::Testnet => Ok(format!("{DID_ION_PREFIX}{TEST_NETWORK}:{did_suffix}")),
    }
}

fn generate_long_form_did_ion_impl(
    network: IonNetwork,
    did_suffix: &str,
    long_form_suffix_data: &str,
) -> Result<String, DidIonError> {
    crate::validate_initial_state::validate_suffix(did_suffix)?;
    crate::validate_initial_state::validate_initial_state(did_suffix, long_form_suffix_data)?;

    match network {
        IonNetwork::Mainnet => Ok(format!(
            "{DID_ION_PREFIX}{did_suffix}:{long_form_suffix_data}"
        )),
        IonNetwork::Testnet => Ok(format!(
            "{DID_ION_PREFIX}{TEST_NETWORK}:{did_suffix}:{long_form_suffix_data}"
        )),
    }
}

fn short_form_did_ion_impl(did: &str) -> Result<String, DidIonError> {
    let parsed = parse_did_ion(did)?;
    generate_did_ion(parsed.network, parsed.did_suffix)
}

fn parse_did_ion_impl(did: &str) -> Result<IonDidIdentifier<'_>, DidIonError> {
    if did.len() > MAX_DID_BYTES {
        return Err(DidIonError::new(DidIonErrorReason::TooLarge));
    }
    let method_specific = did
        .strip_prefix(DID_ION_PREFIX)
        .ok_or(DidIonError::new(DidIonErrorReason::InvalidPrefix))?;
    let parts: Vec<&str> = method_specific.splitn(5, ':').collect();

    match parts.as_slice() {
        [suffix] => parse_mainnet_short(suffix),
        [TEST_NETWORK, suffix] => parse_network_short(suffix),
        [network, _suffix] if is_network_like(network) => {
            Err(DidIonError::new(DidIonErrorReason::UnsupportedNetwork))
        }
        [suffix, long_form_suffix_data] => parse_mainnet_long(suffix, long_form_suffix_data),
        [TEST_NETWORK, suffix, long_form_suffix_data] => {
            parse_network_long(suffix, long_form_suffix_data)
        }
        [network, _suffix, _long_form_suffix_data] => {
            if is_network_like(network) {
                Err(DidIonError::new(DidIonErrorReason::UnsupportedNetwork))
            } else {
                Err(DidIonError::new(DidIonErrorReason::UnexpectedSegment))
            }
        }
        _ => Err(DidIonError::new(DidIonErrorReason::UnexpectedSegment)),
    }
}

fn is_valid_did_ion_impl(did: &str) -> bool {
    parse_did_ion(did).is_ok()
}

fn parse_mainnet_short(suffix: &str) -> Result<IonDidIdentifier<'_>, DidIonError> {
    crate::validate_initial_state::validate_suffix(suffix)?;
    Ok(IonDidIdentifier {
        network: IonNetwork::Mainnet,
        did_suffix: suffix,
        long_form_suffix_data: None,
    })
}

fn parse_network_short(suffix: &str) -> Result<IonDidIdentifier<'_>, DidIonError> {
    crate::validate_initial_state::validate_suffix(suffix)?;
    Ok(IonDidIdentifier {
        network: IonNetwork::Testnet,
        did_suffix: suffix,
        long_form_suffix_data: None,
    })
}

fn parse_mainnet_long<'a>(
    suffix: &'a str,
    long_form_suffix_data: &'a str,
) -> Result<IonDidIdentifier<'a>, DidIonError> {
    crate::validate_initial_state::validate_suffix(suffix)?;
    crate::validate_initial_state::validate_initial_state(suffix, long_form_suffix_data)?;
    Ok(IonDidIdentifier {
        network: IonNetwork::Mainnet,
        did_suffix: suffix,
        long_form_suffix_data: Some(long_form_suffix_data),
    })
}

fn parse_network_long<'a>(
    suffix: &'a str,
    long_form_suffix_data: &'a str,
) -> Result<IonDidIdentifier<'a>, DidIonError> {
    crate::validate_initial_state::validate_suffix(suffix)?;
    crate::validate_initial_state::validate_initial_state(suffix, long_form_suffix_data)?;
    Ok(IonDidIdentifier {
        network: IonNetwork::Testnet,
        did_suffix: suffix,
        long_form_suffix_data: Some(long_form_suffix_data),
    })
}

fn is_network_like(segment: &str) -> bool {
    segment.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
    })
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
