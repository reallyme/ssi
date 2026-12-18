// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::guard_json::JsonValueOwner;
use envelopes_jwk::Jwk;
use reallyme_ssi_proto::generated::legacy_credential::SdJwtConfirmation;
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;

use crate::IetfSdJwtVcError;

pub(crate) fn confirmation_projection(jwk: &Jwk) -> Result<SdJwtConfirmation, IetfSdJwtVcError> {
    let value =
        JsonValueOwner::new(serde_json::to_value(jwk).map_err(|_| IetfSdJwtVcError::InvalidInput)?);
    let generated = LegacyJsonValue::from_json_value(&value);
    let bytes = identity_core_primitives::encode_json::encode_guarded_json(&generated)
        .map_err(|_| IetfSdJwtVcError::InvalidInput)?;
    Ok(SdJwtConfirmation { jwk: bytes })
}

// Only top-level objects declare the algorithm. The descriptor owns both
// reserved names and the distinction between a missing and a present claim.
pub(crate) fn digest_claims(
    digests: &mut Vec<String>,
    algorithm: Option<&str>,
) -> Result<JsonValueOwner, IetfSdJwtVcError> {
    use reallyme_ssi_proto::generated::proto::identity::credential::disclosure::v1::SdJwtDigestClaims;

    if digests.is_empty() {
        return Err(IetfSdJwtVcError::InvalidInput);
    }
    let claims = SdJwtDigestClaims {
        digests: digests.drain(..).map(Into::into).collect(),
        algorithm: algorithm.map(Into::into),
    };
    serde_json::to_value(&claims)
        .map(JsonValueOwner::new)
        .map_err(|_| IetfSdJwtVcError::InvalidInput)
}
