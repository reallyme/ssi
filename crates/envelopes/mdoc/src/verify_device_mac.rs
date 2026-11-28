// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Restrict ISO device MAC framing before delegating authentication to COSE.

use reallyme_codec::cbor::general::MajorType;
use reallyme_cose::{
    cose_verify_mac0_detached, CoseMac0Limits, CoseMac0VerifyRequest, CoseMacAlgorithm, CoseMacKey,
};

use crate::{MdocEnvelopeError, MdocInvalidInputReason, MdocValidationProfile};

const MAC0_FIELDS: u64 = 4;
const ALGORITHM_HEADER: u64 = 1;

pub(crate) fn verify(
    encoded: &[u8],
    expected: &[u8],
    key: &CoseMacKey,
    profile: MdocValidationProfile,
) -> Result<(), MdocEnvelopeError> {
    if key.algorithm() != CoseMacAlgorithm::Hmac256_256 {
        return Err(invalid());
    }
    crate::validate_iso_encoding::validate_cbor_encoding(encoded, profile)
        .map_err(|_| invalid())?;
    let frame = crate::received_cbor::frame(encoded).map_err(|_| invalid())?;
    if frame.header().major_type() != MajorType::Array
        || frame.header().argument() != Some(MAC0_FIELDS)
    {
        return Err(invalid());
    }
    let mut fields = frame.children().map_err(|_| invalid())?;
    let protected = fields.next().ok_or_else(invalid)?.map_err(|_| invalid())?;
    let unprotected = fields.next().ok_or_else(invalid)?.map_err(|_| invalid())?;
    if unprotected.header().major_type() != MajorType::Map
        || unprotected.header().argument() != Some(0)
    {
        return Err(invalid());
    }
    let protected = protected.as_bytes().map_err(|_| invalid())?;
    crate::validate_iso_encoding::validate_cbor_encoding(protected, profile)
        .map_err(|_| invalid())?;
    let protected = crate::received_cbor::frame(protected).map_err(|_| invalid())?;
    // Support the ISO algorithm-only subset explicitly. A generic COSE header
    // accepted by a shared parser is not automatically authorized here.
    if protected.header().major_type() != MajorType::Map || protected.header().argument() != Some(1)
    {
        return Err(invalid());
    }
    let mut entries = protected.children().map_err(|_| invalid())?;
    let label = entries.next().ok_or_else(invalid)?.map_err(|_| invalid())?;
    if label.header().major_type() != MajorType::Unsigned
        || label.header().argument() != Some(ALGORITHM_HEADER)
    {
        return Err(invalid());
    }
    cose_verify_mac0_detached(
        CoseMac0VerifyRequest {
            encoded,
            detached_payload: expected,
            external_aad: &[],
            allowed_algorithms: &[CoseMacAlgorithm::Hmac256_256],
            limits: CoseMac0Limits::default(),
            // Use the existing ISO edition selector; the shared generated
            // profile controls encoding admission, never device trust.
            profile: match profile {
                MdocValidationProfile::Iso18013_5_2021 => {
                    reallyme_cose::containers::ContainerProfile::Iso2021
                }
                MdocValidationProfile::Edition2Draft => {
                    reallyme_cose::containers::ContainerProfile::IsoEdition2Dis
                }
            },
        },
        key,
    )
    .map(drop)
    .map_err(|error| {
        MdocEnvelopeError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
            error.reason(),
            invalid().into(),
        ))
    })
}

const fn invalid() -> MdocEnvelopeError {
    MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::InvalidDeviceAuthentication)
}
