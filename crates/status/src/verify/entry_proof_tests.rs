// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    evaluate_status_entry, CredentialStatusError, CredentialStatusInvalidReason, StatusList,
    StatusPurpose,
};
use crate::{StatusListAlgorithm, StatusListSignature};

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(8)]
fn authenticated_list_entry_distinguishes_revocation_suspension_and_bounds() {
    let index: u64 = kani::any();
    let [low, high]: [u8; 2] = kani::any();
    let revoke: bool = kani::any();
    let list = StatusList {
        issuer: String::new(),
        purpose: if revoke {
            StatusPurpose::Revocation
        } else {
            StatusPurpose::Suspension
        },
        issued_at: 0,
        next_update: 1,
        encoded_list: vec![low, high],
        length: 16,
        list_id: None,
        signature: StatusListSignature {
            alg: StatusListAlgorithm::Ed25519,
            sig_bytes: Vec::new(),
        },
    };
    let result = evaluate_status_entry(&list, index);
    if index >= 16 {
        assert!(matches!(
            result,
            Err(CredentialStatusError::InvalidInput(
                CredentialStatusInvalidReason::InvalidIndex
            ))
        ));
    } else {
        // Interpret both bytes as one little-endian word to obtain an
        // independent reference for the production byte and bit selection.
        let bit = (u16::from_le_bytes([low, high]) >> index) & 1;
        match (bit, revoke) {
            (0, _) => assert!(result.is_ok()),
            (_, true) => assert!(matches!(result, Err(CredentialStatusError::Revoked))),
            (_, false) => assert!(matches!(result, Err(CredentialStatusError::Suspended))),
        }
    }
    kani::cover!(index == 16 && result.is_err());
    kani::cover!(index == 7 && matches!(result, Err(CredentialStatusError::Revoked)));
    kani::cover!(index == 8 && matches!(result, Err(CredentialStatusError::Suspended)));
    kani::cover!(index == 15 && result.is_ok());
}
