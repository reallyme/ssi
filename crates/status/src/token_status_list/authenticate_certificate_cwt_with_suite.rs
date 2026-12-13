// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::cbor::general::{self, Frame, LengthPolicy, Limits, MajorType};
use reallyme_cose::api::contract::{
    CoseContainerPolicy, CoseContainerProfile, CoseContainerPurpose, CoseEnvelopePolicy,
};
use reallyme_cose::containers::{
    verify_container, CertificateValidator, ContainerContent, ContainerLimits, ContainerPolicy,
    ContainerVerifyRequest, SignatureSuite, VerificationSource,
};
use reallyme_cose::iso18013::Iso18013SignatureCurve;
use reallyme_cose::{CoseError, CoseSignatureAlgorithm, MAX_COSE_TYPE_TEXT_BYTES};
use reallyme_ssi_proto::upstream_failure::UpstreamFailure;
use zeroize::Zeroizing;

use super::{
    authenticate_certificate_cwt::ListKind,
    certificate_list_model::IDENTIFIER_LIST_CWT_MEDIA_TYPE,
    model::{TokenStatusListError, MAX_TOKEN_STATUS_CWT_BYTES, STATUS_LIST_CWT_MEDIA_TYPE},
    read_certificate_cwt as read,
};

const COSE_SIGN1_TAG: u64 = 18;
const COSE_TYPE_HEADER: u64 = 16;

pub(super) fn authenticate(
    cwt: &[u8],
    kind: ListKind,
    suite: SignatureSuite,
    validator: &dyn CertificateValidator,
) -> Result<Zeroizing<Vec<u8>>, TokenStatusListError> {
    // Registration and curve are independent caller policy. Only these exact
    // NIST pairs are enabled here; legacy identifiers alone never select a key.
    if !matches!(
        (suite.registration(), suite.curve()),
        (CoseSignatureAlgorithm::Es256, Iso18013SignatureCurve::P256)
            | (CoseSignatureAlgorithm::Es384, Iso18013SignatureCurve::P384)
            | (CoseSignatureAlgorithm::Es512, Iso18013SignatureCurve::P521)
    ) {
        return Err(cose_error(CoseError::UnsupportedAlgorithm));
    }
    let policy = CoseContainerPolicy::default()
        .with_profile(CoseContainerProfile::IsoEdition2Dis)
        .with_purpose(CoseContainerPurpose::MsoRevocation)
        .with_envelope(CoseEnvelopePolicy::Untagged);
    let verified = verify_container(
        ContainerVerifyRequest {
            encoded: sign1_child(cwt)?.received_bytes(),
            content: ContainerContent::Attached,
            external_aad: &[],
            policy: ContainerPolicy::try_from(&policy).map_err(cose_error)?,
            allowed_suites: &[suite],
            limits: ContainerLimits {
                encoded_bytes: MAX_TOKEN_STATUS_CWT_BYTES,
                payload_bytes: MAX_TOKEN_STATUS_CWT_BYTES,
                external_aad_bytes: 0,
            },
        },
        VerificationSource::Certificates(validator),
    )
    .map_err(cose_error)?;
    let expected_type = match kind {
        ListKind::Status => STATUS_LIST_CWT_MEDIA_TYPE,
        ListKind::Identifier => IDENTIFIER_LIST_CWT_MEDIA_TYPE,
    };
    let protected = read::payload(verified.protected_headers()).map_err(header_error)?;
    let media_type = read::integer_member(&protected, COSE_TYPE_HEADER)
        .map_err(header_error)?
        .ok_or(TokenStatusListError::Authentication)?;
    if read::text(&media_type, MAX_COSE_TYPE_TEXT_BYTES)
        .map_err(header_error)?
        .as_str()
        != expected_type
    {
        return Err(TokenStatusListError::Authentication);
    }
    let mut payload = Zeroizing::new(Vec::new());
    payload
        .try_reserve_exact(verified.payload().len())
        .map_err(|_| TokenStatusListError::Authentication)?;
    payload.extend_from_slice(verified.payload());
    Ok(payload)
}

fn sign1_child(cwt: &[u8]) -> Result<Frame<'_>, TokenStatusListError> {
    let limits = Limits::default()
        .with_input_bytes(MAX_TOKEN_STATUS_CWT_BYTES)
        .map_err(codec_error)?;
    let tagged =
        general::frame_exact(cwt, limits, LengthPolicy::DefiniteOnly).map_err(codec_error)?;
    if tagged.header().major_type() != MajorType::Tag
        || tagged.header().argument() != Some(COSE_SIGN1_TAG)
    {
        return Err(TokenStatusListError::Authentication);
    }
    let mut children = tagged.children().map_err(codec_error)?;
    // CWT requires tag 18; the ISO container contract takes its untagged child.
    // Lending this exact original span preserves every authenticated byte.
    let child = children
        .next()
        .ok_or(TokenStatusListError::Authentication)?
        .map_err(codec_error)?;
    if children.next().is_some() {
        return Err(TokenStatusListError::Authentication);
    }
    Ok(child)
}

fn cose_error(error: CoseError) -> TokenStatusListError {
    TokenStatusListError::Upstream(UpstreamFailure::cose(
        error.reason(),
        TokenStatusListError::Authentication.into(),
    ))
}

fn codec_error(error: general::CborError) -> TokenStatusListError {
    TokenStatusListError::Upstream(UpstreamFailure::codec_general_cbor(
        error.reason(),
        TokenStatusListError::Authentication.into(),
    ))
}

fn header_error(error: TokenStatusListError) -> TokenStatusListError {
    TokenStatusListError::from_component(error, TokenStatusListError::Authentication)
}
