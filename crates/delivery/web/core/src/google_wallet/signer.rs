// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::save::GoogleWalletJwtSigner;
use crate::WebDeliveryError;

use envelopes_jwk::Jwk;
use envelopes_jwt::jwt::encode_signed_jwt;
use reallyme_ssi_proto::generated::legacy_wallet_delivery::GoogleWalletSaveClaims;

include!("generated/signer_models_api.rs");

impl<'a> GoogleWalletJwtSigner for GoogleWalletJwtSignerImpl<'a> {
    fn sign_jwt(&self, payload_json: &[u8]) -> Result<String, WebDeliveryError> {
        // The embedded payload is already JSON. Check the exact bytes before
        // signing, including duplicate names that a map conversion would lose.
        identity_core_primitives::validate_json::validate_json(payload_json)
            .map_err(|_| WebDeliveryError::Serialization)?;
        let claims = GoogleWalletSaveClaims {
            iss: self.issuer.to_owned().into(),
            aud: "google".to_owned().into(),
            typ: "savetowallet".to_owned().into(),
            payload: payload_json.to_vec().into(),
        };
        encode_signed_jwt(&claims, self.jwk, self.private_key).map_err(|error| {
            WebDeliveryError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
                error.reason(),
                (WebDeliveryError::SigningFailed).into(),
            ))
        })
    }
}
