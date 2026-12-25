// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure OAuth client decisions for security-sensitive HTTP responses.

use reallyme_ssi_proto::generated::proto::identity::oauth::v1::AttestationChallengeResponse;
use zeroize::Zeroizing;

use crate::error::{OauthError, OauthResult, Reason};
use crate::strict_json::validate_strict_json;
use crate::validation::{validate_issuer_identifier, validate_token, MAX_JSON_BYTES};

const HTTP_STATUS_OK: u16 = 200;
const HTTP_STATUS_BAD_REQUEST: u16 = 400;
const HTTP_STATUS_UNAUTHORIZED: u16 = 401;
const USE_DPOP_NONCE: &str = "use_dpop_nonce";
const APPLICATION_JSON: &str = "application/json";

include!("generated/client_response_models_api.rs");

include!("generated/client_response_methods_api.rs");

impl AttestationChallenge {
    fn as_str_impl(&self) -> &str {
        self.value.as_str()
    }
}

include!("generated/client_response_operations_api.rs");

fn parse_attestation_challenge_response_impl(
    status: u16,
    content_type: &str,
    cache_control_values: &[&str],
    body: &[u8],
) -> OauthResult<AttestationChallenge> {
    if status != HTTP_STATUS_OK
        || !is_json_media_type(content_type)
        || !has_no_store(cache_control_values)
        || body.len() > MAX_JSON_BYTES
    {
        return Err(OauthError::new(Reason::InvalidAttestationChallengeResponse));
    }
    validate_strict_json(body)
        .map_err(|_| OauthError::new(Reason::InvalidAttestationChallengeResponse))?;
    let value: AttestationChallengeResponse = buffa::DecodeOptions::new()
        .with_max_message_size(MAX_JSON_BYTES)
        .decode_json_from_slice(body)
        .map_err(|_| OauthError::new(Reason::InvalidAttestationChallengeResponse))?;
    let challenge = value
        .attestation_challenge
        .as_ref()
        .ok_or_else(|| OauthError::new(Reason::InvalidAttestationChallengeResponse))?;
    validate_token(challenge.as_ref())
        .map_err(|_| OauthError::new(Reason::InvalidAttestationChallengeResponse))?;
    Ok(AttestationChallenge {
        value: Zeroizing::new(challenge.as_ref().to_owned()),
    })
}

fn parse_attestation_challenge_header_impl(values: &[&str]) -> OauthResult<AttestationChallenge> {
    let [challenge] = values else {
        return Err(OauthError::new(Reason::InvalidAttestationChallengeResponse));
    };
    validate_token(challenge)
        .map_err(|_| OauthError::new(Reason::InvalidAttestationChallengeResponse))?;
    Ok(AttestationChallenge {
        value: Zeroizing::new((*challenge).to_owned()),
    })
}

fn evaluate_dpop_nonce_response_impl<'a>(
    endpoint: DpopNonceEndpoint,
    status: u16,
    error: Option<&str>,
    dpop_nonce_values: &'a [&'a str],
    retry_already_attempted: bool,
) -> OauthResult<DpopNonceDecision<'a>> {
    if dpop_nonce_values.len() > 1 {
        return Err(OauthError::new(Reason::InvalidDpopNonceResponse));
    }
    let nonce = dpop_nonce_values.first().copied();
    if let Some(value) = nonce {
        validate_dpop_nonce(value)?;
    }

    let challenge = match endpoint {
        DpopNonceEndpoint::AuthorizationServer => {
            status == HTTP_STATUS_BAD_REQUEST && error == Some(USE_DPOP_NONCE)
        }
        DpopNonceEndpoint::ResourceServer => {
            status == HTTP_STATUS_UNAUTHORIZED && error == Some(USE_DPOP_NONCE)
        }
    };
    if challenge && nonce.is_none() {
        return Err(OauthError::new(Reason::InvalidDpopNonceResponse));
    }
    if challenge && retry_already_attempted {
        return Err(OauthError::new(Reason::DpopNonceRetryExhausted));
    }

    Ok(DpopNonceDecision {
        nonce,
        retry: challenge,
    })
}

fn validate_authorization_response_issuer_impl(
    expected_issuer: &str,
    metadata_advertises_issuer: bool,
    response_issuer_values: &[&str],
    policy: AuthorizationResponseIssuerPolicy,
) -> OauthResult<()> {
    validate_issuer_identifier(expected_issuer)?;
    if response_issuer_values.len() > 1 {
        return Err(OauthError::new(Reason::AuthorizationServerIssuerMismatch));
    }
    let received = response_issuer_values.first().copied();
    if let Some(value) = received {
        validate_issuer_identifier(value)
            .map_err(|_| OauthError::new(Reason::AuthorizationServerIssuerMismatch))?;
        if value != expected_issuer {
            return Err(OauthError::new(Reason::AuthorizationServerIssuerMismatch));
        }
    }

    if metadata_advertises_issuer || policy == AuthorizationResponseIssuerPolicy::RequireExact {
        return received.map_or_else(
            || Err(OauthError::new(Reason::AuthorizationResponseIssuerRequired)),
            |_| Ok(()),
        );
    }
    if received.is_some() && policy == AuthorizationResponseIssuerPolicy::MetadataDrivenStrict {
        return Err(OauthError::new(
            Reason::AuthorizationResponseIssuerUnexpected,
        ));
    }
    Ok(())
}

fn is_json_media_type(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case(APPLICATION_JSON))
}

fn has_no_store(values: &[&str]) -> bool {
    values.iter().any(|value| {
        value
            .split(',')
            .any(|directive| directive.trim().eq_ignore_ascii_case("no-store"))
    })
}

fn validate_dpop_nonce(value: &str) -> OauthResult<()> {
    if value.is_empty()
        || value.len() > crate::validation::MAX_TOKEN_BYTES
        || value
            .bytes()
            .any(|byte| !matches!(byte, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
    {
        return Err(OauthError::new(Reason::InvalidDpopNonceResponse));
    }
    Ok(())
}
