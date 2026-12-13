// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::mem::ManuallyDrop;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;

use super::{resolve_assertion_method, Es256JwsCid2025Error, VerificationMethod};

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(8)]
fn assertion_method_must_be_authorized_in_the_document_being_verified() {
    let authorized: bool = kani::any();
    let local_match: bool = kani::any();
    let request_first: bool = kani::any();
    let requested = if request_first { "#a" } else { "#b" };
    let other = if request_first { "#b" } else { "#a" };
    let assertions = [if authorized { requested } else { other }.to_owned()];
    // The fixture contains public identifiers. This proof checks method
    // authorization independently of the method destructor's zeroization.
    let local = ManuallyDrop::new([VerificationMethod {
        id: if local_match { requested } else { other }.to_owned(),
        vm_type: String::new(),
        controller: "local".to_owned(),
        public_key_multibase: String::new(),
        algorithm: None,
    }]);
    let result = resolve_assertion_method(&assertions, local.as_slice(), requested);
    if !authorized {
        assert!(
            ((result).err().map(IdentityReason::from)
                == Some(IdentityReason::from(
                    Es256JwsCid2025Error::VerificationMethodNotAllowed
                )))
        );
    } else if !local_match {
        assert!(
            ((result).err().map(IdentityReason::from)
                == Some(IdentityReason::from(
                    Es256JwsCid2025Error::VerificationMethodNotFound
                )))
        );
    } else {
        let method = *result.as_ref().expect("authorized local method");
        assert!(core::ptr::eq(method, local.first().expect("local method")));
    }
    kani::cover!(!authorized && local_match && result.is_err());
    kani::cover!(authorized && !local_match && result.is_err());
    kani::cover!(authorized && local_match && result.is_ok());
}
