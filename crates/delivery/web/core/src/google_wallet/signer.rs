// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::save::GoogleWalletJwtSigner;
use crate::WebDeliveryError;

use envelopes_jwk::Jwk;
use envelopes_jwt::jwt::encode_signed_jwt;
use reallyme_ssi_proto::generated::legacy_wallet_delivery::GoogleWalletSaveClaims;
use serde_json::Value;
use zeroize::Zeroize;

/// JOSE-backed Google Wallet JWT signer.
pub struct GoogleWalletJwtSignerImpl<'a> {
    /// Issuer identifier (service account email or issuer identifier)
    pub issuer: &'a str,

    /// JWK describing a signing key supported by the bundled JOSE backend.
    /// Deployments that require an RSA service-account key must implement the
    /// injected [`GoogleWalletJwtSigner`] boundary with an RSA-capable signer.
    pub jwk: &'a Jwk,

    /// Raw private key bytes
    pub private_key: &'a [u8],
}

impl<'a> GoogleWalletJwtSigner for GoogleWalletJwtSignerImpl<'a> {
    fn sign_jwt(&self, payload_json: &[u8]) -> Result<String, WebDeliveryError> {
        let claims = GoogleWalletSaveClaims {
            iss: self.issuer.to_owned().into(),
            aud: "google".to_owned().into(),
            typ: "savetowallet".to_owned().into(),
            payload: payload_json.to_vec().into(),
        };
        // The existing compact JWT reflects serde_json's map ordering, both
        // when preserve_order is enabled and when maps use sorted keys.
        let mut value =
            serde_json::to_value(&claims).map_err(|_| WebDeliveryError::Serialization)?;
        let signed = encode_signed_jwt(&value, self.jwk, self.private_key).map_err(|error| {
            WebDeliveryError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
                error.reason(),
                (WebDeliveryError::SigningFailed).into(),
            ))
        });
        clear_json(&mut value);
        signed
    }
}

fn clear_json(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(values) => values.iter_mut().for_each(clear_json),
        Value::Object(values) => {
            for (mut key, mut value) in core::mem::take(values) {
                key.zeroize();
                clear_json(&mut value);
            }
        }
        scalar => *scalar = Value::Null,
    }
}
