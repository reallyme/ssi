// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_oauth::{
    LegacyAuthorizationServerMetadata, LegacyGrantTypeList, LegacyMetadataStringList,
};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

use super::AuthorizationServerMetadata;
use crate::par::GrantType;

impl Serialize for AuthorizationServerMetadata {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut projection =
            LegacyAuthorizationServerMetadata::default().with_issuer(self.issuer.clone());
        projection.authorization_endpoint = self.authorization_endpoint.clone().map(Into::into);
        projection.token_endpoint = self.token_endpoint.clone().map(Into::into);
        projection.pushed_authorization_request_endpoint = self
            .pushed_authorization_request_endpoint
            .clone()
            .map(Into::into);
        projection.challenge_endpoint = self.challenge_endpoint.clone().map(Into::into);
        projection.jwks_uri = self.jwks_uri.clone().map(Into::into);
        projection.require_pushed_authorization_requests =
            self.require_pushed_authorization_requests;
        projection.authorization_response_iss_parameter_supported =
            self.authorization_response_iss_parameter_supported;
        if let Some(grants) = &self.grant_types_supported {
            let mut list = LegacyGrantTypeList::default();
            for grant in grants {
                let label = match grant {
                    GrantType::AuthorizationCode => "authorization_code",
                    GrantType::RefreshToken => "refresh_token",
                    GrantType::PreAuthorizedCode => {
                        "urn:ietf:params:oauth:grant-type:pre-authorized_code"
                    }
                };
                list.values.push(label.to_owned().into());
            }
            projection = projection.with_grant_types_supported(list);
        }
        if let Some(values) = &self.response_types_supported {
            projection = projection.with_response_types_supported(string_list(values));
        }
        if let Some(values) = &self.code_challenge_methods_supported {
            projection = projection.with_code_challenge_methods_supported(string_list(values));
        }
        if let Some(values) = &self.dpop_signing_alg_values_supported {
            projection = projection.with_dpop_signing_alg_values_supported(string_list(values));
        }
        if let Some(values) = &self.token_endpoint_auth_methods_supported {
            projection = projection.with_token_endpoint_auth_methods_supported(string_list(values));
        }
        if let Some(values) = &self.client_attestation_signing_alg_values_supported {
            projection = projection
                .with_client_attestation_signing_alg_values_supported(string_list(values));
        }
        if let Some(values) = &self.client_attestation_pop_signing_alg_values_supported {
            projection = projection
                .with_client_attestation_pop_signing_alg_values_supported(string_list(values));
        }
        projection.serialize(serializer)
    }
}

fn string_list(values: &[String]) -> LegacyMetadataStringList {
    let mut list = LegacyMetadataStringList::default();
    list.values = values.iter().cloned().map(Into::into).collect();
    list
}

fn strings_from_projection(list: &LegacyMetadataStringList) -> Vec<String> {
    list.values
        .iter()
        .map(|value| value.as_ref().to_owned())
        .collect()
}

pub(super) fn from_projection<E: de::Error>(
    wire: &LegacyAuthorizationServerMetadata,
) -> Result<AuthorizationServerMetadata, E> {
    // Servers may offer grants this client cannot exercise. Preserve the
    // presence of the list so an explicit list never activates RFC 8414's
    // omitted-list authorization-code default.
    let grants = wire
        .grant_types_supported
        .as_option()
        .map(|list| {
            let mut supported = Vec::new();
            for label in &list.values {
                crate::validation::validate_token(label).map_err(E::custom)?;
                if label.bytes().any(|byte| !byte.is_ascii_graphic()) {
                    return Err(E::custom("invalid grant type"));
                }
                if let Ok(grant) =
                    GrantType::deserialize(de::value::StrDeserializer::<E>::new(label))
                {
                    supported.push(grant);
                }
            }
            Ok(supported)
        })
        .transpose()?;
    Ok(AuthorizationServerMetadata {
        issuer: wire.issuer.as_ref().to_owned(),
        authorization_endpoint: wire.authorization_endpoint.as_deref().map(str::to_owned),
        token_endpoint: wire.token_endpoint.as_deref().map(str::to_owned),
        pushed_authorization_request_endpoint: wire
            .pushed_authorization_request_endpoint
            .as_deref()
            .map(str::to_owned),
        challenge_endpoint: wire.challenge_endpoint.as_deref().map(str::to_owned),
        jwks_uri: wire.jwks_uri.as_deref().map(str::to_owned),
        grant_types_supported: grants,
        response_types_supported: wire
            .response_types_supported
            .as_option()
            .map(strings_from_projection),
        code_challenge_methods_supported: wire
            .code_challenge_methods_supported
            .as_option()
            .map(strings_from_projection),
        dpop_signing_alg_values_supported: wire
            .dpop_signing_alg_values_supported
            .as_option()
            .map(strings_from_projection),
        token_endpoint_auth_methods_supported: wire
            .token_endpoint_auth_methods_supported
            .as_option()
            .map(strings_from_projection),
        client_attestation_signing_alg_values_supported: wire
            .client_attestation_signing_alg_values_supported
            .as_option()
            .map(strings_from_projection),
        client_attestation_pop_signing_alg_values_supported: wire
            .client_attestation_pop_signing_alg_values_supported
            .as_option()
            .map(strings_from_projection),
        require_pushed_authorization_requests: wire.require_pushed_authorization_requests,
        authorization_response_iss_parameter_supported: wire
            .authorization_response_iss_parameter_supported,
    })
}

impl<'de> Deserialize<'de> for AuthorizationServerMetadata {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = LegacyAuthorizationServerMetadata::deserialize(deserializer)?;
        let metadata = from_projection::<D::Error>(&wire)?;
        metadata
            .validate()
            .map_err(|_| de::Error::custom("invalid authorization server metadata"))?;
        Ok(metadata)
    }
}
