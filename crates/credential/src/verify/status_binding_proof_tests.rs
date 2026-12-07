// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;

use reallyme_credential_status::{
    StatusList, StatusListAlgorithm, StatusListSignature, StatusPurpose,
};

use super::{
    verify_bound_status_list, CredentialError, CredentialStatus, CredentialStatusReason,
    IssuerIdentifier,
};

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
// The list identity includes 32 opaque bytes, compared with the signed pointer.
#[kani::unwind(34)]
fn status_list_binding_preserves_pointer_and_authenticated_signer() {
    let id: [u8; 32] = kani::any();
    let list_id: Option<[u8; 32]> = kani::any();
    let purpose_matches: bool = kani::any();
    let issuer_text_matches: bool = kani::any();
    let authenticated_signer_matches: bool = kani::any();
    let signature_passes: bool = kani::any();
    let index: u64 = kani::any();
    let issuer = IssuerIdentifier::Did("i".to_owned());
    let status = CredentialStatus {
        status_list_url: String::new(),
        status_list_id: id,
        status_list_index: index,
        purpose: StatusPurpose::Revocation,
    };
    let list = StatusList {
        issuer: if issuer_text_matches { "i" } else { "j" }.to_owned(),
        purpose: if purpose_matches {
            StatusPurpose::Revocation
        } else {
            StatusPurpose::Suspension
        },
        issued_at: 0,
        next_update: 1,
        encoded_list: Vec::new(),
        length: 0,
        list_id,
        signature: StatusListSignature {
            alg: StatusListAlgorithm::Ed25519,
            sig_bytes: Vec::new(),
        },
    };
    let pointer_matches = purpose_matches && issuer_text_matches && list_id == Some(id);
    let stage = Cell::new(0);
    let result = verify_bound_status_list(
        &issuer,
        &status,
        &list,
        |observed_index| {
            assert_eq!(stage.replace(1), 0);
            assert_eq!(observed_index, index);
            if signature_passes {
                Ok(())
            } else {
                Err(CredentialError::Status(
                    CredentialStatusReason::InvalidSignature,
                ))
            }
        },
        || {
            assert_eq!(stage.replace(2), 1);
            if authenticated_signer_matches {
                issuer.clone()
            } else {
                IssuerIdentifier::Did("j".to_owned())
            }
        },
    );
    if !pointer_matches {
        assert_eq!(stage.get(), 0);
        assert!(
            ((result).err().map(IdentityReason::from)
                == Some(IdentityReason::from(CredentialError::Status(
                    CredentialStatusReason::StatusPointerMismatch
                ))))
        );
    } else if !signature_passes {
        assert_eq!(stage.get(), 1);
        assert!(
            ((result).err().map(IdentityReason::from)
                == Some(IdentityReason::from(CredentialError::Status(
                    CredentialStatusReason::InvalidSignature
                ))))
        );
    } else {
        assert_eq!(stage.get(), 2);
        assert_eq!(result.is_ok(), authenticated_signer_matches);
    }
    kani::cover!(pointer_matches && signature_passes && result.is_ok());
    kani::cover!(
        pointer_matches && signature_passes && !authenticated_signer_matches && result.is_err()
    );
    kani::cover!(pointer_matches && !signature_passes && stage.get() == 1);
    kani::cover!(issuer_text_matches && purpose_matches && list_id != Some(id) && stage.get() == 0);
}
