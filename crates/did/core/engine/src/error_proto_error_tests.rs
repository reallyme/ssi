// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{CanonicalStateViolation, DidCoreError};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

#[test]
fn did_core_error_maps_to_identity_core_proto_reason() {
    assert_eq!(
        IdentityCoreErrorReason::from(DidCoreError::InvalidCanonicalState(
            CanonicalStateViolation::UnsupportedVerificationMethodAlgorithm
        )),
        IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_UNSUPPORTED_ALGORITHM
    );
    assert_eq!(
        IdentityCoreErrorReason::from(DidCoreError::PolicyViolation),
        IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_POLICY_VIOLATION
    );
}

#[test]
fn history_failures_retain_their_wire_categories() {
    use crate::wire::{CoreHistoryError, CoreHistoryErrorReason as History};
    use IdentityCoreErrorReason as Wire;
    for (reason, expected) in [
        (
            History::Identifier,
            Wire::IDENTITY_CORE_ERROR_REASON_DID_INVALID_METHOD_IDENTIFIER,
        ),
        (
            History::Limit,
            Wire::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED,
        ),
        (
            History::Encoding,
            Wire::IDENTITY_CORE_ERROR_REASON_INVALID_ENCODING,
        ),
        (
            History::Commitment,
            Wire::IDENTITY_CORE_ERROR_REASON_DID_INVALID_DOCUMENT,
        ),
        (
            History::Transition,
            Wire::IDENTITY_CORE_ERROR_REASON_INVALID_STATE,
        ),
        (
            History::Policy,
            Wire::IDENTITY_CORE_ERROR_REASON_DID_INVALID_UPDATE_POLICY,
        ),
        (
            History::Attestation,
            Wire::IDENTITY_CORE_ERROR_REASON_INVALID_PROOF,
        ),
    ] {
        assert_eq!(Wire::from(CoreHistoryError::from(reason)), expected);
    }
}
