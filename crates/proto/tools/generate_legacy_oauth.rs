// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Configure schema-generated OAuth compatibility records.

use super::{OAUTH_PACKAGE, SERDE, SERIALIZE};

pub(super) fn configure(mut config: buffa_build::Config) -> buffa_build::Config {
    for name in [
        "PkceChallenge",
        "ParRequest",
        "ParResponse",
        "AttestationClientAuthentication",
        "AttestationPopHeader",
        "AttestationPopClaims",
        "DpopClaims",
        "DpopHeader",
        "ClientAttestationBindingClaims",
        "ClientAttestationConfirmation",
        "AuthorizationServerMetadata",
        "ClientAttestationHeader",
        "ClientAttestationTemporalClaims",
        "ClientInstanceStatusClaims",
        "ClientInstanceStatus",
        "ClientInstanceStatusReference",
        "ClientInstanceStatusList",
    ] {
        config = config.message_attribute(
            format!("{OAUTH_PACKAGE}.Legacy{name}"),
            format!("{SERDE} #[serde(rename = {name:?})]"),
        );
    }
    config = config
        .field_attribute(
            format!("{OAUTH_PACKAGE}.LegacyClientInstanceStatusClaims.client_status"),
            "#[serde(default, deserialize_with = \"crate::legacy_present::deserialize_message\")]",
        )
        .message_attribute(
            format!("{OAUTH_PACKAGE}.LegacyDpopHeader"),
            "#[serde(deny_unknown_fields)]",
        )
        .message_attribute(
            format!("{OAUTH_PACKAGE}.LegacyClientAttestationConfirmation"),
            "#[serde(deny_unknown_fields)]",
        )
        .message_attribute(
            format!("{OAUTH_PACKAGE}.LegacyMetadataStringList"),
            format!("{SERDE} #[serde(transparent)]"),
        )
        .message_attribute(
            format!("{OAUTH_PACKAGE}.LegacyGrantTypeList"),
            format!("{SERDE} #[serde(transparent)]"),
        )
        .string_type_custom_in(
            "crate::GuardedJsonLabel",
            &[format!("{OAUTH_PACKAGE}.LegacyGrantTypeList.values")],
        )
        .message_attribute(
            format!("{OAUTH_PACKAGE}.LegacyAttestationProfileClaims"),
            SERIALIZE,
        )
        .message_attribute(
            format!("{OAUTH_PACKAGE}.LegacyAttestationPopHeader"),
            "#[serde(deny_unknown_fields)]",
        )
        .message_attribute(
            format!("{OAUTH_PACKAGE}.LegacyAdditionalAuthorizationParameters"),
            format!("{SERDE} #[serde(transparent)]"),
        )
        .string_type_custom_in(
            "crate::GuardedJsonLabel",
            &[format!(
                "{OAUTH_PACKAGE}.LegacyPkceChallenge.code_challenge_method"
            )],
        );
    for field in [
        "LegacyClientInstanceStatus.status",
        "LegacyClientInstanceStatusReference.status_list",
    ] {
        config = config.field_attribute(
            format!("{OAUTH_PACKAGE}.{field}"),
            "#[serde(deserialize_with = \"crate::legacy_present::deserialize_message\")]",
        );
    }
    for path in [
        "LegacyDpopHeader.jwk",
        "LegacyClientAttestationConfirmation.jwk",
    ] {
        config = config.field_attribute(
            format!("{OAUTH_PACKAGE}.{path}"),
            "#[serde(deserialize_with = \"crate::legacy_json_value::deserialize_required\")]",
        );
    }
    for field in [
        "authorization_endpoint",
        "token_endpoint",
        "pushed_authorization_request_endpoint",
        "challenge_endpoint",
        "jwks_uri",
        "require_pushed_authorization_requests",
        "authorization_response_iss_parameter_supported",
    ] {
        config = config.field_attribute(
            format!("{OAUTH_PACKAGE}.LegacyAuthorizationServerMetadata.{field}"),
            "#[serde(skip_serializing_if = \"Option::is_none\")]",
        );
    }
    config = config.field_attribute(
        format!("{OAUTH_PACKAGE}.LegacyClientAttestationHeader.crit"),
        "#[serde(default, skip_serializing_if = \"::buffa::json_helpers::skip_if::is_unset_message_field\")]",
    );
    for field in [
        "grant_types_supported",
        "response_types_supported",
        "code_challenge_methods_supported",
        "dpop_signing_alg_values_supported",
        "token_endpoint_auth_methods_supported",
        "client_attestation_signing_alg_values_supported",
        "client_attestation_pop_signing_alg_values_supported",
    ] {
        config = config.field_attribute(
            format!("{OAUTH_PACKAGE}.LegacyAuthorizationServerMetadata.{field}"),
            "#[serde(default, skip_serializing_if = \"::buffa::json_helpers::skip_if::is_unset_message_field\")]",
        );
    }
    for field in [
        "LegacyAttestationProfileClaims.iss",
        "LegacyAttestationProfileClaims.challenge",
        "LegacyAttestationPopClaims.challenge",
        "LegacyDpopClaims.ath",
        "LegacyDpopClaims.nonce",
    ] {
        config = config.field_attribute(
            format!("{OAUTH_PACKAGE}.{field}"),
            "#[serde(skip_serializing_if = \"Option::is_none\")]",
        );
    }
    for field in [
        "redirect_uri",
        "scope",
        "state",
        "dpop_jkt",
        "authorization_details",
        "resource",
        "issuer_state",
        "request",
    ] {
        config = config.field_attribute(
            format!("{OAUTH_PACKAGE}.LegacyParRequest.{field}"),
            "#[serde(skip_serializing_if = \"Option::is_none\")]",
        );
    }
    for field in [
        "pkce",
        "attestation_client_authentication",
        "additional_parameters",
    ] {
        config = config.field_attribute(
            format!("{OAUTH_PACKAGE}.LegacyParRequest.{field}"),
            "#[serde(default, skip_serializing_if = \"::buffa::json_helpers::skip_if::is_unset_message_field\")]",
        );
    }
    config.field_attribute(
        format!("{OAUTH_PACKAGE}.LegacyParRequest.additional_parameters"),
        "#[serde(deserialize_with = \"crate::legacy_oauth_parameters::deserialize\")]",
    )
}
