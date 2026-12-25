// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::error::{OauthError, Reason};
use reallyme_ssi_proto::generated::legacy_oauth::{
    LegacyAdditionalAuthorizationParameters, LegacyAttestationClientAuthentication,
    LegacyAttestationPopClaims, LegacyAttestationPopHeader, LegacyDpopClaims, LegacyParRequest,
    LegacyParResponse, LegacyPkceChallenge,
};

use super::{AdditionalAuthorizationParameters, ParRequest, ParResponse};
use crate::attestation_client_auth::{
    AttestationClientAuthentication, AttestationPopClaims, AttestationPopHeader,
};
use crate::dpop::DpopClaims;
use crate::pkce::{CodeChallengeMethod, PkceChallenge};

impl From<&PkceChallenge> for LegacyPkceChallenge {
    fn from(value: &PkceChallenge) -> Self {
        let method = match value.code_challenge_method {
            CodeChallengeMethod::S256 => reallyme_ssi_proto::generated::legacy_oauth::CodeChallengeMethod::CODE_CHALLENGE_METHOD_S256_JSON_NAME,
        };
        Self::default()
            .with_code_challenge(value.code_challenge.clone())
            .with_code_challenge_method(method.to_owned())
    }
}

impl TryFrom<&LegacyPkceChallenge> for PkceChallenge {
    type Error = OauthError;
    fn try_from(value: &LegacyPkceChallenge) -> Result<Self, Self::Error> {
        use reallyme_ssi_proto::generated::legacy_oauth::CodeChallengeMethod as WireMethod;
        if WireMethod::from_legacy_json_name(&value.code_challenge_method)
            != Some(WireMethod::CODE_CHALLENGE_METHOD_S256)
        {
            return Err(OauthError::new(Reason::InvalidPkce));
        }
        Ok(Self {
            code_challenge: value.code_challenge.as_ref().to_owned(),
            code_challenge_method: CodeChallengeMethod::S256,
        })
    }
}

impl From<&AttestationClientAuthentication> for LegacyAttestationClientAuthentication {
    fn from(value: &AttestationClientAuthentication) -> Self {
        Self::default()
            .with_client_attestation(value.client_attestation.clone())
            .with_client_attestation_pop(value.client_attestation_pop.clone())
    }
}

impl From<&LegacyAttestationClientAuthentication> for AttestationClientAuthentication {
    fn from(value: &LegacyAttestationClientAuthentication) -> Self {
        Self {
            client_attestation: value.client_attestation.as_ref().to_owned(),
            client_attestation_pop: value.client_attestation_pop.as_ref().to_owned(),
        }
    }
}

impl From<&AdditionalAuthorizationParameters> for LegacyAdditionalAuthorizationParameters {
    fn from(value: &AdditionalAuthorizationParameters) -> Self {
        let mut projection = Self::default();
        projection.parameters = value
            .parameters
            .iter()
            .map(|(key, value)| (key.clone().into(), value.clone().into()))
            .collect();
        projection
    }
}

impl From<&LegacyAdditionalAuthorizationParameters> for AdditionalAuthorizationParameters {
    fn from(value: &LegacyAdditionalAuthorizationParameters) -> Self {
        Self {
            parameters: value
                .parameters
                .iter()
                .map(|(key, value)| (key.as_ref().to_owned(), value.as_ref().to_owned()))
                .collect(),
        }
    }
}

impl From<&ParRequest> for LegacyParRequest {
    fn from(value: &ParRequest) -> Self {
        let mut projection = LegacyParRequest::default()
            .with_client_id(value.client_id.clone())
            .with_response_type(value.response_type.clone());
        projection.redirect_uri = value.redirect_uri.clone().map(Into::into);
        projection.scope = value.scope.clone().map(Into::into);
        projection.state = value.state.clone().map(Into::into);
        projection.dpop_jkt = value.dpop_jkt.clone().map(Into::into);
        projection.authorization_details = value.authorization_details.clone().map(Into::into);
        projection.resource = value.resource.clone().map(Into::into);
        projection.issuer_state = value.issuer_state.clone().map(Into::into);
        projection.request = value.request.clone().map(Into::into);
        if let Some(pkce) = &value.pkce {
            projection = projection.with_pkce(LegacyPkceChallenge::from(pkce));
        }
        if let Some(authentication) = &value.attestation_client_authentication {
            projection = projection.with_attestation_client_authentication(
                LegacyAttestationClientAuthentication::from(authentication),
            );
        }
        if !value.additional_parameters.is_empty() {
            projection = projection.with_additional_parameters(
                LegacyAdditionalAuthorizationParameters::from(&value.additional_parameters),
            );
        }
        projection
    }
}

impl TryFrom<&LegacyParRequest> for ParRequest {
    type Error = OauthError;
    fn try_from(projection: &LegacyParRequest) -> Result<Self, Self::Error> {
        // Validate the enum before copying any identifiers out of the guard.
        let pkce = projection
            .pkce
            .as_option()
            .map(PkceChallenge::try_from)
            .transpose()?;
        Ok(Self {
            client_id: projection.client_id.as_ref().to_owned(),
            response_type: projection.response_type.as_ref().to_owned(),
            redirect_uri: projection.redirect_uri.as_deref().map(str::to_owned),
            scope: projection.scope.as_deref().map(str::to_owned),
            state: projection.state.as_deref().map(str::to_owned),
            pkce,
            dpop_jkt: projection.dpop_jkt.as_deref().map(str::to_owned),
            authorization_details: projection
                .authorization_details
                .as_deref()
                .map(str::to_owned),
            resource: projection.resource.as_deref().map(str::to_owned),
            issuer_state: projection.issuer_state.as_deref().map(str::to_owned),
            request: projection.request.as_deref().map(str::to_owned),
            attestation_client_authentication: projection
                .attestation_client_authentication
                .as_option()
                .map(Into::into),
            additional_parameters: projection
                .additional_parameters
                .as_option()
                .map(Into::into)
                .unwrap_or_default(),
        })
    }
}

impl From<&ParResponse> for LegacyParResponse {
    fn from(value: &ParResponse) -> Self {
        LegacyParResponse::default()
            .with_request_uri(value.request_uri.clone())
            .with_expires_in(value.expires_in)
    }
}

impl From<&LegacyParResponse> for ParResponse {
    fn from(projection: &LegacyParResponse) -> Self {
        Self {
            request_uri: projection.request_uri.as_ref().to_owned(),
            expires_in: projection.expires_in,
        }
    }
}

impl From<&AttestationPopHeader> for LegacyAttestationPopHeader {
    fn from(value: &AttestationPopHeader) -> Self {
        LegacyAttestationPopHeader::default()
            .with_typ(value.typ.clone())
            .with_alg(value.alg.clone())
    }
}

impl From<&LegacyAttestationPopHeader> for AttestationPopHeader {
    fn from(projection: &LegacyAttestationPopHeader) -> Self {
        Self {
            typ: projection.typ.as_ref().to_owned(),
            alg: projection.alg.as_ref().to_owned(),
        }
    }
}

impl From<&AttestationPopClaims> for LegacyAttestationPopClaims {
    fn from(value: &AttestationPopClaims) -> Self {
        let mut projection = LegacyAttestationPopClaims::default()
            .with_aud(value.aud.clone())
            .with_jti(value.jti.clone())
            .with_iat(value.iat);
        projection.challenge = value.challenge.clone().map(Into::into);
        projection
    }
}

impl From<&LegacyAttestationPopClaims> for AttestationPopClaims {
    fn from(projection: &LegacyAttestationPopClaims) -> Self {
        Self {
            aud: projection.aud.as_ref().to_owned(),
            jti: projection.jti.as_ref().to_owned(),
            iat: projection.iat,
            challenge: projection.challenge.as_deref().map(str::to_owned),
        }
    }
}

impl From<&DpopClaims> for LegacyDpopClaims {
    fn from(value: &DpopClaims) -> Self {
        let mut projection = LegacyDpopClaims::default()
            .with_jti(value.jti.clone())
            .with_htm(value.htm.clone())
            .with_htu(value.htu.clone())
            .with_iat(value.iat);
        projection.ath = value.ath.clone().map(Into::into);
        projection.nonce = value.nonce.clone().map(Into::into);
        projection
    }
}

impl From<&LegacyDpopClaims> for DpopClaims {
    fn from(projection: &LegacyDpopClaims) -> Self {
        Self {
            jti: projection.jti.as_ref().to_owned(),
            htm: projection.htm.as_ref().to_owned(),
            htu: projection.htu.as_ref().to_owned(),
            iat: projection.iat,
            ath: projection.ath.as_deref().map(str::to_owned),
            nonce: projection.nonce.as_deref().map(str::to_owned),
        }
    }
}
