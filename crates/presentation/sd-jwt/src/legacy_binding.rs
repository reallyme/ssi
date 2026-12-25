// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_base64url::{base64url_to_bytes, bytes_to_base64url};
use reallyme_ssi_proto::generated::legacy_credential::LegacyMerkleKeyBindingClaims;
use reallyme_ssi_proto::generated::legacy_credential::MerkleHolderClaims;
use reallyme_ssi_proto::generated::proto::identity::presentation::legacy::v1::LegacyMerkleBinding;

use crate::SdJwtVpError;

pub(crate) fn key_binding_payload(
    envelope_hash: &[u8],
    disclosure_hash: &[u8],
    aud: &str,
    nonce: &str,
    iat: u64,
) -> LegacyMerkleKeyBindingClaims {
    let binding = LegacyMerkleBinding::default()
        .with_disclosure_set_hash(bytes_to_base64url(disclosure_hash));
    LegacyMerkleKeyBindingClaims::default()
        .with_sd_hash(bytes_to_base64url(envelope_hash))
        .with_binding(binding)
        .with_aud(aud.to_owned())
        .with_nonce(nonce.to_owned())
        .with_iat(iat)
}

pub(crate) fn decode_disclosure_set_hash(
    payload: &MerkleHolderClaims,
) -> Result<Vec<u8>, SdJwtVpError> {
    let encoded = payload
        .disclosure_set_hash
        .as_ref()
        .ok_or(SdJwtVpError::DisclosureSetMismatch)?;
    base64url_to_bytes(encoded.as_ref()).map_err(|error| {
        SdJwtVpError::Upstream(identity_core_primitives::map_codec_error::base64url(
            error,
            (SdJwtVpError::DisclosureSetMismatch).into(),
        ))
    })
}
