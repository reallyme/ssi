// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_base64url::{base64url_to_bytes, bytes_to_base64url};
use reallyme_crypto_proto::SecretString;
use reallyme_ssi_proto::generated::proto::identity::credential::v1::{
    ClaimOpening, ClaimOpeningView,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::SdJwtVpError;

// The legacy JSON tuple projects the ClaimOpening fields in this fixed order.
// Its three byte projections use base64url, and index stays a JSON number.
type EncodedOpening<P> = (JsonText, P, JsonText, u32, Vec<JsonText>);

#[derive(Serialize, Deserialize)]
struct JsonText(#[serde(with = "buffa::json_helpers::string_policy")] SecretString);

// JSON permits six output bytes per escaped input byte. The fixed bound
// covers two pairs of brackets, four commas, six quotes, and a u32.
const MAX_JSON_ESCAPE_BYTES: usize = 6;
const JSON_TUPLE_FIXED_BYTES: usize = 24;
const JSON_MERKLE_ENTRY_OVERHEAD: usize = 3;

pub(crate) fn encode_opening(opening: &ClaimOpeningView<'_>) -> Result<String, SdJwtVpError> {
    let fields: EncodedOpening<&str> = (
        JsonText(bytes_to_base64url(opening.salt).into()),
        opening.claim_path,
        JsonText(bytes_to_base64url(opening.value).into()),
        opening.index,
        opening
            .merkle_path
            .iter()
            .map(|digest| JsonText(bytes_to_base64url(digest).into()))
            .collect(),
    );
    let capacity = json_capacity(&fields).ok_or(SdJwtVpError::Serialization)?;
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(capacity)
        .map_err(|_| SdJwtVpError::Serialization)?;
    bytes.resize(capacity, 0);
    // A fixed slice keeps the private JSON in one wiping allocation even if
    // serialization fails.
    let mut remaining = bytes.as_mut_slice();
    serde_json::to_writer(&mut remaining, &fields).map_err(|_| SdJwtVpError::Serialization)?;
    let length = capacity
        .checked_sub(remaining.len())
        .ok_or(SdJwtVpError::Serialization)?;
    bytes.truncate(length);
    Ok(bytes_to_base64url(&bytes))
}

fn json_capacity((salt, claim_path, value, _, path): &EncodedOpening<&str>) -> Option<usize> {
    let base = claim_path
        .len()
        .checked_mul(MAX_JSON_ESCAPE_BYTES)?
        .checked_add(salt.0.as_str().len())?
        .checked_add(value.0.as_str().len())?
        .checked_add(JSON_TUPLE_FIXED_BYTES)?;
    path.iter().try_fold(base, |total, digest| {
        total
            .checked_add(digest.0.as_str().len())?
            .checked_add(JSON_MERKLE_ENTRY_OVERHEAD)
    })
}

pub(crate) fn decode_opening(
    encoded: &str,
    max_claim_path_bytes: usize,
    max_merkle_depth: usize,
) -> Result<ClaimOpening, SdJwtVpError> {
    let bytes = Zeroizing::new(base64url_to_bytes(encoded).map_err(|error| {
        SdJwtVpError::Upstream(identity_core_primitives::map_codec_error::base64url(
            error,
            (SdJwtVpError::InvalidDisclosure).into(),
        ))
    })?);
    let (JsonText(salt), JsonText(claim_path), JsonText(value), index, path): EncodedOpening<
        JsonText,
    > = serde_json::from_slice(&bytes).map_err(|_| SdJwtVpError::InvalidDisclosure)?;
    if claim_path.as_ref().len() > max_claim_path_bytes || path.len() > max_merkle_depth {
        return Err(SdJwtVpError::InvalidDisclosure);
    }

    let mut opening = ClaimOpening::default()
        .with_claim_path(claim_path)
        .with_index(index)
        .with_salt(base64url_to_bytes(salt.as_ref()).map_err(|error| {
            SdJwtVpError::Upstream(identity_core_primitives::map_codec_error::base64url(
                error,
                (SdJwtVpError::InvalidDisclosure).into(),
            ))
        })?)
        .with_value(base64url_to_bytes(value.as_ref()).map_err(|error| {
            SdJwtVpError::Upstream(identity_core_primitives::map_codec_error::base64url(
                error,
                (SdJwtVpError::InvalidDisclosure).into(),
            ))
        })?);
    for JsonText(sibling) in path {
        let digest = base64url_to_bytes(sibling.as_ref()).map_err(|error| {
            SdJwtVpError::Upstream(identity_core_primitives::map_codec_error::base64url(
                error,
                (SdJwtVpError::InvalidDisclosure).into(),
            ))
        })?;
        opening.merkle_path.push(digest.into());
    }
    Ok(opening)
}
