// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{authenticate_device_document, MsoDeviceEvidence, PresentedDeviceData};
use crate::validate_presented_device_key_authorizations::{
    device_element_allowed, device_namespace_grant, DeviceNamespaceGrant,
};
use crate::verify_issuer_items::{issuer_namespace_digests, verify_namespace_digest};
use crate::{MdocEnvelopeError, MdocInvalidInputReason, ValidityInfo};
use core::cell::Cell;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(5)]
fn device_document_authenticates_the_issuer_key_transcript_and_claims_in_order() {
    let issuer_ok: bool = kani::any();
    let device_ok: bool = kani::any();
    let claims_ok: bool = kani::any();
    let now: u64 = kani::any();
    let transcript = [kani::any::<u8>()];
    let key = [kani::any::<u8>()];
    let device_auth = [kani::any::<u8>()];
    let namespace_bytes = [kani::any::<u8>()];
    let validity = ValidityInfo {
        signed: 1,
        valid_from: 2,
        valid_until: 4,
        expected_update: None,
    };
    let stage = Cell::new(0);
    let result = authenticate_device_document(
        PresentedDeviceData {
            document_type: "t",
            signature: &device_auth,
            namespaces: &namespace_bytes,
            transcript: &transcript,
        },
        now,
        || {
            assert_eq!(stage.replace(1), 0);
            if issuer_ok {
                Ok((key, validity))
            } else {
                Err(MdocEnvelopeError::InvalidSignature)
            }
        },
        |(key, validity)| MsoDeviceEvidence {
            key,
            authorizations: None,
            validity,
        },
        |input| {
            assert_eq!(stage.replace(2), 1);
            assert_eq!(input.device_key_cose_key_cbor, key);
            assert_eq!(input.expected_session_transcript_cbor, transcript);
            assert_eq!(input.device_auth, device_auth);
            assert_eq!(input.device_name_spaces_cbor, namespace_bytes);
            assert_eq!(input.doc_type, "t");
            if device_ok {
                Ok(())
            } else {
                Err(MdocEnvelopeError::InvalidDeviceSignature)
            }
        },
        |authorizations, bytes| {
            assert_eq!(stage.replace(3), 2);
            assert!(authorizations.is_none());
            assert_eq!(bytes, namespace_bytes);
            if claims_ok {
                Ok(())
            } else {
                Err(MdocEnvelopeError::InvalidInput(
                    MdocInvalidInputReason::InvalidDeviceAuthentication,
                ))
            }
        },
    );
    let valid_time = (2..4).contains(&now);
    if !issuer_ok {
        assert!(
            ((result).err().map(IdentityReason::from)
                == Some(IdentityReason::from(MdocEnvelopeError::InvalidSignature)))
        );
        assert_eq!(stage.get(), 1);
    } else if !valid_time {
        assert!(
            ((result).err().map(IdentityReason::from)
                == Some(IdentityReason::from(MdocEnvelopeError::Expired)))
        );
        assert_eq!(stage.get(), 1);
    } else if !device_ok {
        assert!(
            ((result).err().map(IdentityReason::from)
                == Some(IdentityReason::from(
                    MdocEnvelopeError::InvalidDeviceSignature
                )))
        );
        assert_eq!(stage.get(), 2);
    } else if !claims_ok {
        assert!(
            ((result).err().map(IdentityReason::from)
                == Some(IdentityReason::from(MdocEnvelopeError::InvalidInput(
                    MdocInvalidInputReason::InvalidDeviceAuthentication
                ))))
        );
        assert_eq!(stage.get(), 3);
    } else {
        assert!(result.is_ok());
        assert_eq!(stage.get(), 3);
    }
    kani::cover!(!issuer_ok && device_ok && result.is_err());
    kani::cover!(issuer_ok && now == 4 && result.is_err());
    kani::cover!(issuer_ok && valid_time && !device_ok && result.is_err());
    kani::cover!(issuer_ok && valid_time && device_ok && !claims_ok && result.is_err());
    kani::cover!(result.is_ok());
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(8)]
fn issuer_item_digests_are_scoped_to_namespace_and_identifier() {
    let expected: [u8; 2] = kani::any();
    let actual: [u8; 2] = kani::any();
    let wrong_namespace: bool = kani::any();
    let id: u64 = kani::any();
    let namespace = if wrong_namespace { "b" } else { "a" };
    let namespace_present = issuer_namespace_digests(namespace, |selected| {
        assert_eq!(selected, namespace);
        (selected == "a").then_some(expected.as_slice())
    });
    let result = namespace_present.and_then(|bytes| {
        verify_namespace_digest(id, &actual, |selected| {
            assert_eq!(selected, id);
            (selected == 0).then_some(bytes)
        })
    });
    let matches_selected = actual == expected;
    assert_eq!(
        result.is_ok(),
        !wrong_namespace && id == 0 && matches_selected
    );
    kani::cover!(!wrong_namespace && id == 0 && result.is_ok());
    kani::cover!(wrong_namespace && id == 0 && matches_selected && result.is_err());
    kani::cover!(id != 0 && matches_selected && result.is_err());
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(6)]
fn device_claims_require_authenticated_namespace_or_element_authorization() {
    let entire_namespace: bool = kani::any();
    let matching_namespace: bool = kani::any();
    let matching_element: bool = kani::any();
    let namespace = if matching_namespace { "a" } else { "b" };
    let element = if matching_element { "x" } else { "y" };
    let whole = [if entire_namespace { "a" } else { "unrelated" }.to_owned()];
    let elements = ["x".to_owned()];
    let allowed = match device_namespace_grant(&whole, namespace, |name| {
        assert_eq!(name, namespace);
        (!entire_namespace && name == "a").then_some(elements.as_slice())
    }) {
        Some(DeviceNamespaceGrant::All) => true,
        Some(DeviceNamespaceGrant::Elements(elements)) => device_element_allowed(elements, element),
        None => false,
    };
    assert_eq!(
        allowed,
        matching_namespace && (entire_namespace || matching_element)
    );
    kani::cover!(entire_namespace && !matching_element && allowed);
    kani::cover!(!entire_namespace && matching_element && allowed);
    kani::cover!(!entire_namespace && !matching_element && matching_namespace && !allowed);
    kani::cover!(!matching_namespace && !allowed);
}
