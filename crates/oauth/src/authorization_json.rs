// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_oauth::{
    LegacyAdditionalAuthorizationParameters, LegacyAttestationClientAuthentication,
    LegacyAttestationPopClaims, LegacyAttestationPopHeader, LegacyDpopClaims, LegacyParRequest,
    LegacyParResponse, LegacyPkceChallenge,
};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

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

fn pkce_from_projection<E: de::Error>(value: &LegacyPkceChallenge) -> Result<PkceChallenge, E> {
    let method = CodeChallengeMethod::deserialize(de::value::StrDeserializer::<E>::new(
        &value.code_challenge_method,
    ))?;
    Ok(PkceChallenge {
        code_challenge: value.code_challenge.as_ref().to_owned(),
        code_challenge_method: method,
    })
}

impl Serialize for PkceChallenge {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        LegacyPkceChallenge::from(self).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PkceChallenge {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        pkce_from_projection(&LegacyPkceChallenge::deserialize(deserializer)?)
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

impl Serialize for AttestationClientAuthentication {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        LegacyAttestationClientAuthentication::from(self).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for AttestationClientAuthentication {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = LegacyAttestationClientAuthentication::deserialize(deserializer)?;
        Ok((&value).into())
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

impl Serialize for AdditionalAuthorizationParameters {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        LegacyAdditionalAuthorizationParameters::from(self).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for AdditionalAuthorizationParameters {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = LegacyAdditionalAuthorizationParameters::deserialize(deserializer)?;
        Ok((&value).into())
    }
}

impl Serialize for ParRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut projection = LegacyParRequest::default()
            .with_client_id(self.client_id.clone())
            .with_response_type(self.response_type.clone());
        projection.redirect_uri = self.redirect_uri.clone().map(Into::into);
        projection.scope = self.scope.clone().map(Into::into);
        projection.state = self.state.clone().map(Into::into);
        projection.dpop_jkt = self.dpop_jkt.clone().map(Into::into);
        projection.authorization_details = self.authorization_details.clone().map(Into::into);
        projection.resource = self.resource.clone().map(Into::into);
        projection.issuer_state = self.issuer_state.clone().map(Into::into);
        projection.request = self.request.clone().map(Into::into);
        if let Some(pkce) = &self.pkce {
            projection = projection.with_pkce(LegacyPkceChallenge::from(pkce));
        }
        if let Some(authentication) = &self.attestation_client_authentication {
            projection = projection.with_attestation_client_authentication(
                LegacyAttestationClientAuthentication::from(authentication),
            );
        }
        if !self.additional_parameters.is_empty() {
            projection = projection.with_additional_parameters(
                LegacyAdditionalAuthorizationParameters::from(&self.additional_parameters),
            );
        }
        projection.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ParRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let projection = LegacyParRequest::deserialize(deserializer)?;
        // Validate the enum before copying any identifiers out of the guard.
        let pkce = projection
            .pkce
            .as_option()
            .map(pkce_from_projection)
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

impl Serialize for ParResponse {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        LegacyParResponse::default()
            .with_request_uri(self.request_uri.clone())
            .with_expires_in(self.expires_in)
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ParResponse {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let projection = LegacyParResponse::deserialize(deserializer)?;
        Ok(Self {
            request_uri: projection.request_uri.as_ref().to_owned(),
            expires_in: projection.expires_in,
        })
    }
}

impl Serialize for AttestationPopHeader {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        LegacyAttestationPopHeader::default()
            .with_typ(self.typ.clone())
            .with_alg(self.alg.clone())
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for AttestationPopHeader {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let projection = LegacyAttestationPopHeader::deserialize(deserializer)?;
        Ok(Self {
            typ: projection.typ.as_ref().to_owned(),
            alg: projection.alg.as_ref().to_owned(),
        })
    }
}

impl Serialize for AttestationPopClaims {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut projection = LegacyAttestationPopClaims::default()
            .with_aud(self.aud.clone())
            .with_jti(self.jti.clone())
            .with_iat(self.iat);
        projection.challenge = self.challenge.clone().map(Into::into);
        projection.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for AttestationPopClaims {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let projection = LegacyAttestationPopClaims::deserialize(deserializer)?;
        Ok(Self {
            aud: projection.aud.as_ref().to_owned(),
            jti: projection.jti.as_ref().to_owned(),
            iat: projection.iat,
            challenge: projection.challenge.as_deref().map(str::to_owned),
        })
    }
}

impl Serialize for DpopClaims {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut projection = LegacyDpopClaims::default()
            .with_jti(self.jti.clone())
            .with_htm(self.htm.clone())
            .with_htu(self.htu.clone())
            .with_iat(self.iat);
        projection.ath = self.ath.clone().map(Into::into);
        projection.nonce = self.nonce.clone().map(Into::into);
        projection.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DpopClaims {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let projection = LegacyDpopClaims::deserialize(deserializer)?;
        Ok(Self {
            jti: projection.jti.as_ref().to_owned(),
            htm: projection.htm.as_ref().to_owned(),
            htu: projection.htu.as_ref().to_owned(),
            iat: projection.iat,
            ath: projection.ath.as_deref().map(str::to_owned),
            nonce: projection.nonce.as_deref().map(str::to_owned),
        })
    }
}
