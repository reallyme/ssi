// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_crypto::{
    jwk::{proto_options::ProtectedJwk, Jwk},
    CryptoError,
};
use reallyme_ssi_proto::upstream_failure::UpstreamFailure;
use zeroize::Zeroizing;

use crate::SdJwtEnvelopeError;

pub(crate) fn read_confirmation_key(
    value: &reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue,
    invalid: SdJwtEnvelopeError,
) -> Result<ProtectedJwk, SdJwtEnvelopeError> {
    let encoded =
        buffa::json::encode_guarded_json(value, crate::holder_binding::MAX_ISSUER_PAYLOAD_BYTES)
            .map_err(|_| invalid)?;
    let key = Jwk::from_json_bytes(&encoded).map_err(|_| invalid)?;
    protect_jwk(key, invalid)
}

pub(crate) fn protect_jwk(
    jwk: Jwk,
    invalid: SdJwtEnvelopeError,
) -> Result<ProtectedJwk, SdJwtEnvelopeError> {
    ProtectedJwk::try_from(jwk).map_err(|error| key_failure(error, invalid))
}

pub(crate) fn public_key_bytes(
    jwk: &Jwk,
    invalid: SdJwtEnvelopeError,
) -> Result<Zeroizing<Vec<u8>>, SdJwtEnvelopeError> {
    jwk.public_key_bytes()
        .map(Zeroizing::new)
        .map_err(|error| key_failure(error, invalid))
}

pub(crate) fn key_failure(error: CryptoError, invalid: SdJwtEnvelopeError) -> SdJwtEnvelopeError {
    SdJwtEnvelopeError::Upstream(UpstreamFailure::crypto(error.reason(), invalid.into()))
}
