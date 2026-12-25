// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::cbor::general::MajorType;

use crate::device_auth::{iso_device_auth, iso_device_key_suite};
use crate::{
    MdocDeviceAuthenticationEvidence, MdocDeviceAuthenticationProfile,
    MdocDeviceAuthenticationVerificationInput, MdocEnvelopeError, MdocInvalidInputReason,
    MdocValidationProfile, DEVICE_AUTHENTICATION_CONTEXT,
};

include!("generated/verify_exact_device_authentication_operations_api.rs");

fn verify_exact_device_authentication_impl(
    input: &MdocDeviceAuthenticationVerificationInput,
) -> Result<(), MdocEnvelopeError> {
    verify(input, None)
}

fn verify_exact_device_authentication_with_mac_key_impl(
    input: &MdocDeviceAuthenticationVerificationInput,
    key: &reallyme_cose::CoseMacKey,
) -> Result<(), MdocEnvelopeError> {
    verify(input, Some(key))
}

fn verify(
    input: &MdocDeviceAuthenticationVerificationInput,
    mac_key: Option<&reallyme_cose::CoseMacKey>,
) -> Result<(), MdocEnvelopeError> {
    let profile = match input.profile.as_known() {
        Some(MdocDeviceAuthenticationProfile::Iso2021) => MdocValidationProfile::Iso18013_5_2021,
        Some(MdocDeviceAuthenticationProfile::Edition2Draft) => {
            MdocValidationProfile::Edition2Draft
        }
        _ => return Err(invalid()),
    };
    let expected = input.expected_authentication_cbor.as_slice();
    crate::validate_iso_encoding::validate_tagged_encoding(expected, profile)
        .map_err(|_| invalid())?;
    validate_context(expected, profile)?;

    match (&input.authentication, mac_key) {
        (Some(MdocDeviceAuthenticationEvidence::DeviceSignatureCbor(signature)), None) => {
            let encoded_key = input.device_key_cose_key_cbor.as_slice();
            let suite = iso_device_key_suite(encoded_key)?.ok_or_else(invalid)?;
            let key = iso_device_auth::public_key(suite, encoded_key)?;
            iso_device_auth::verify(suite, key, signature, expected, profile)
        }
        (Some(MdocDeviceAuthenticationEvidence::DeviceMacCbor(mac)), Some(key))
            if input.device_key_cose_key_cbor.is_empty() =>
        {
            super::verify_device_mac::verify(mac, expected, key, profile)
        }
        _ => Err(invalid()),
    }
}

fn validate_context(bytes: &[u8], profile: MdocValidationProfile) -> Result<(), MdocEnvelopeError> {
    let outer = crate::received_cbor::frame(bytes).map_err(|_| invalid())?;
    let tagged = outer.tagged_bytes().map_err(|_| invalid())?;
    let inner = crate::received_cbor::frame(tagged.payload_bytes()).map_err(|_| invalid())?;
    if inner.header().major_type() != MajorType::Array || inner.header().argument() != Some(4) {
        return Err(invalid());
    }
    let mut fields = inner.children().map_err(|_| invalid())?;
    let context = fields.next().ok_or_else(invalid)?.map_err(|_| invalid())?;
    let transcript = fields.next().ok_or_else(invalid)?.map_err(|_| invalid())?;
    let doc_type = fields.next().ok_or_else(invalid)?.map_err(|_| invalid())?;
    let namespaces = fields.next().ok_or_else(invalid)?.map_err(|_| invalid())?;
    if context.as_text().map_err(|_| invalid())? != DEVICE_AUTHENTICATION_CONTEXT
        || transcript.header().major_type() != MajorType::Array
        || transcript.header().argument() != Some(3)
        || doc_type.as_text().map_err(|_| invalid())?.trim().is_empty()
    {
        return Err(invalid());
    }
    crate::validate_iso_encoding::validate_tagged_encoding(namespaces.received_bytes(), profile)
        .map_err(|_| invalid())?;
    let namespaces = namespaces.tagged_bytes().map_err(|_| invalid())?;
    let map = crate::received_cbor::frame(namespaces.payload_bytes()).map_err(|_| invalid())?;
    if map.header().major_type() != MajorType::Map {
        return Err(invalid());
    }
    Ok(())
}

const fn invalid() -> MdocEnvelopeError {
    MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::InvalidDeviceAuthentication)
}
