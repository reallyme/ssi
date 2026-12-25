// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! TS 119 475 WRPRC-specific protected JAdES header policy.

use reallyme_ssi_proto::generated::legacy_jades::LegacyTypedCertificateHeader as WrprcJadesHeader;
use zeroize::Zeroizing;

use crate::{RegistrationError, RegistrationErrorReason};

const WRPRC_JWT_TYPE: &str = "rc-wrp+jwt";

const MAX_X5C_CERTIFICATES: usize = 10;
const MAX_X5C_CERTIFICATE_BASE64_BYTES: usize = 87_384;

pub(super) fn validate_wrprc_jades_header(compact: &str) -> Result<(), RegistrationError> {
    let header = parse_wrprc_header(compact)?;
    // ETSI TS 119 475 V1.2.1 GEN-5.2.2-01 and Table 5 make both
    // explicit typing and the embedded x5c chain mandatory for WRPRC JWTs.
    match header.typ.as_deref() {
        Some(WRPRC_JWT_TYPE) => {}
        Some(_) => return Err(invalid(RegistrationErrorReason::UnsupportedProfile)),
        None => return Err(invalid(RegistrationErrorReason::MissingField)),
    }
    if header
        .x5c
        .as_option()
        .is_none_or(|chain| chain.values.is_empty())
    {
        return Err(invalid(RegistrationErrorReason::MissingSignerCertificate));
    }
    Ok(())
}

pub(super) fn presented_signer_certificate(
    compact: &str,
) -> Result<Zeroizing<Vec<u8>>, RegistrationError> {
    if compact.len() > super::super::MAX_REPRESENTATION_BYTES {
        return Err(invalid(RegistrationErrorReason::InputTooLarge));
    }
    validate_wrprc_jades_header(compact)?;
    let header = parse_wrprc_header(compact)?;
    let chain = header
        .x5c
        .as_option()
        .map(|chain| &chain.values)
        .ok_or_else(|| invalid(RegistrationErrorReason::MissingSignerCertificate))?;
    if chain.is_empty() || chain.len() > MAX_X5C_CERTIFICATES {
        return Err(invalid(RegistrationErrorReason::ResourceLimitExceeded));
    }
    let encoded = chain
        .first()
        .ok_or_else(|| invalid(RegistrationErrorReason::MissingSignerCertificate))?;
    if encoded.is_empty() || encoded.len() > MAX_X5C_CERTIFICATE_BASE64_BYTES {
        return Err(invalid(RegistrationErrorReason::ResourceLimitExceeded));
    }
    let der = Zeroizing::new(
        reallyme_codec::base64::base64_to_bytes(encoded)
            .map_err(|_| invalid(RegistrationErrorReason::InvalidCertificate))?,
    );
    if Zeroizing::new(reallyme_codec::base64::bytes_to_base64(&der)).as_str() != encoded.as_ref()
        || der.is_empty()
        || der.len() > super::super::MAX_SIGNER_CERTIFICATE_BYTES
        || !reallyme_trust_x509::validate_certificate_der(&der)
    {
        return Err(invalid(RegistrationErrorReason::InvalidCertificate));
    }
    Ok(der)
}

fn parse_wrprc_header(compact: &str) -> Result<WrprcJadesHeader, RegistrationError> {
    use reallyme_jose::api::contract::{
        JoseJwsTransportCharacterPolicy as Characters, JoseJwsTransportFrameBudgets,
        JoseJwsTransportMemberPolicy, JoseJwsTransportPolicy,
    };
    use reallyme_jose::jws::transport::{
        frame_compact_jws_unauthenticated, FrameCompactJwsRequest,
    };
    let limit = u64::try_from(reallyme_jose::jws::MAX_COMPACT_JWS_BYTES)
        .map_err(|_| invalid(RegistrationErrorReason::InvalidCompactJws))?;
    let member = || {
        JoseJwsTransportMemberPolicy::default()
            .with_characters(Characters::JOSE_JWS_TRANSPORT_CHARACTER_POLICY_OPAQUE_UTF8)
            .with_allow_empty(false)
    };
    let policy = JoseJwsTransportPolicy::default()
        .with_protected_header(member())
        .with_payload(member())
        .with_signature(member());
    let budgets = JoseJwsTransportFrameBudgets::default().with_max_input_bytes(limit);
    let parts = frame_compact_jws_unauthenticated(&FrameCompactJwsRequest {
        compact, policy: &policy, budgets: &budgets,
    })
    .map_err(|error| RegistrationError::Component {
        reason: RegistrationErrorReason::InvalidCompactJws,
        failure: reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.stack_reason(),
            reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_INVALID_ENCODING,
        ),
    })?;
    let protected = parts.protected_header();
    let protected = Zeroizing::new(
        reallyme_codec::base64url::base64url_to_bytes(protected)
            .map_err(|_| invalid(RegistrationErrorReason::InvalidCompactJws))?,
    );
    buffa::DecodeOptions::new()
        .decode_json_from_slice(&protected)
        .map_err(|_| invalid(RegistrationErrorReason::InvalidCompactJws))
}

const fn invalid(reason: RegistrationErrorReason) -> RegistrationError {
    RegistrationError::from_reason(reason)
}
