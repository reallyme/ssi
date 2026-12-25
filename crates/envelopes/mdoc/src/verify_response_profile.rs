// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    MdocCertificatePathValidation, MdocEnvelopeError, MdocValidationProfile,
    VerifiedMdocDeviceResponse,
};
use reallyme_cose::Algorithm;

include!("generated/verify_response_profile_providers_api.rs");

fn verify_mdoc_device_response_with_profile_impl<F>(
    bytes: &[u8],
    profile: MdocValidationProfile,
    resolver: F,
    transcript: &[u8],
    now_unix: u64,
) -> Result<VerifiedMdocDeviceResponse, MdocEnvelopeError>
where
    F: Fn(Algorithm, &[u8]) -> Option<Vec<u8>>,
{
    super::verify_mdoc_device_response_with(
        bytes,
        |document| {
            let payload =
                crate::validate_issuer_auth(&document.issuer_signed.issuer_auth, &resolver)?;
            super::verified_mdoc_from_mso_cbor_with_profile(document, &payload, profile)
        },
        transcript,
        now_unix,
        profile,
    )
}

fn verify_mdoc_device_response_with_x5chain_and_profile_impl<F>(
    bytes: &[u8],
    profile: MdocValidationProfile,
    resolver: F,
    transcript: &[u8],
    now_unix: u64,
) -> Result<VerifiedMdocDeviceResponse, MdocEnvelopeError>
where
    F: Fn(&[Vec<u8>], u64) -> Option<MdocCertificatePathValidation>,
{
    super::verify_mdoc_device_response_with(
        bytes,
        |document| {
            let authenticated =
                super::authenticate_issuer_signed_mdoc_with_x5chain(document, &resolver, profile)?;
            super::validate_iaca_time(&authenticated, now_unix)?;
            Ok(authenticated.verified)
        },
        transcript,
        now_unix,
        profile,
    )
}
