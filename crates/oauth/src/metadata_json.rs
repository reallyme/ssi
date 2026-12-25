// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::error::{OauthError, OauthResult, Reason};
use reallyme_ssi_proto::generated::legacy_oauth::GrantType as WireGrant;
use reallyme_ssi_proto::generated::legacy_oauth::{
    LegacyAuthorizationServerMetadata, LegacyGrantTypeList, LegacyMetadataStringList,
};

use super::AuthorizationServerMetadata;
use crate::par::GrantType;

impl AuthorizationServerMetadata {
    pub(super) fn projection(&self) -> OauthResult<LegacyAuthorizationServerMetadata> {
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
                    GrantType::AuthorizationCode => WireGrant::GRANT_TYPE_AUTHORIZATION_CODE,
                    GrantType::RefreshToken => WireGrant::GRANT_TYPE_REFRESH_TOKEN,
                    GrantType::PreAuthorizedCode => WireGrant::GRANT_TYPE_PRE_AUTHORIZED_CODE,
                }
                .legacy_json_name()
                .ok_or(OauthError::new(Reason::InvalidJson))?;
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
        Ok(projection)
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

pub(super) fn from_projection(
    wire: &LegacyAuthorizationServerMetadata,
) -> OauthResult<AuthorizationServerMetadata> {
    // Servers may offer grants this client cannot exercise. Preserve the
    // presence of the list so an explicit list never activates RFC 8414's
    // omitted-list authorization-code default.
    let grants = wire
        .grant_types_supported
        .as_option()
        .map(|list| {
            let mut supported = Vec::new();
            supported
                .try_reserve_exact(list.values.len())
                .map_err(|_| OauthError::new(Reason::InvalidJson))?;
            for label in &list.values {
                crate::validation::validate_token(label)
                    .map_err(|_| OauthError::new(Reason::InvalidJson))?;
                if label.bytes().any(|byte| !byte.is_ascii_graphic()) {
                    return Err(OauthError::new(Reason::InvalidJson));
                }
                match WireGrant::from_legacy_json_name(label) {
                    Some(WireGrant::GRANT_TYPE_AUTHORIZATION_CODE) => {
                        supported.push(GrantType::AuthorizationCode)
                    }
                    Some(WireGrant::GRANT_TYPE_REFRESH_TOKEN) => {
                        supported.push(GrantType::RefreshToken)
                    }
                    Some(WireGrant::GRANT_TYPE_PRE_AUTHORIZED_CODE) => {
                        supported.push(GrantType::PreAuthorizedCode)
                    }
                    _ => continue,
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
