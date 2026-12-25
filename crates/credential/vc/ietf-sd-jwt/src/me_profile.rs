// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use reallyme_ssi_proto::generated::legacy_json::LegacyJsonObject;
use reallyme_ssi_proto::generated::proto::identity::credential::v1::{
    MeProfileClaims, MeProfileMerkleBinding as WireMerkleBinding,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::IetfSdJwtVcError;

include!("generated/me_profile_symbols_api.rs");
const MERKLE_ROOT_LEN: usize = 32;
const MERKLE_ROOT_B64U_LEN: usize = 43;
const MAX_COMMITMENT_ALGORITHM_BYTES: usize = 64;

include!("generated/me_profile_models_api.rs");

impl fmt::Debug for MeProfileMerkleBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MeProfileMerkleBinding([REDACTED])")
    }
}

impl Zeroize for MeProfileMerkleBinding {
    fn zeroize(&mut self) {
        self.merkle_root_b64u.zeroize();
        self.commitment_alg.zeroize();
    }
}

impl Drop for MeProfileMerkleBinding {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for MeProfileMerkleBinding {}

include!("generated/me_profile_methods_api.rs");

impl MeProfileMerkleBinding {
    fn new_impl(
        merkle_root_b64u: impl Into<String>,
        commitment_alg: impl Into<String>,
    ) -> Result<Self, IetfSdJwtVcError> {
        let binding = Self {
            merkle_root_b64u: merkle_root_b64u.into(),
            commitment_alg: commitment_alg.into(),
        };
        validate_merkle_binding(&binding)?;
        Ok(binding)
    }
}

include!("generated/me_profile_operations_api.rs");

fn insert_me_profile_merkle_binding_impl(
    payload: &mut LegacyJsonObject,
    binding: &MeProfileMerkleBinding,
) -> Result<(), IetfSdJwtVcError> {
    if payload.contains_key(ME_PROFILE_EXTENSION_CLAIM) {
        return Err(IetfSdJwtVcError::InvalidInput);
    }
    validate_merkle_binding(binding)?;

    let claims = MeProfileClaims::default().with_me_zk(WireMerkleBinding {
        merkle_root: binding.merkle_root_b64u.clone().into(),
        alg: binding.commitment_alg.clone().into(),
    });
    let encoded = identity_core_primitives::encode_json::encode_guarded_json_with_limit(
        &claims,
        crate::sensitive::MAX_SD_JWT_DISCLOSURE_BYTES,
    )
    .map_err(|_| IetfSdJwtVcError::InvalidInput)?;
    let mut projection = crate::project_claims::decode_projection(&encoded)?;
    let fields = projection
        .as_object_mut()
        .ok_or(IetfSdJwtVcError::InvalidInput)?;
    for member in &mut fields.members {
        if payload.contains_key(member.name.as_str()) {
            return Err(IetfSdJwtVcError::ReservedClaimKey);
        }
        payload.members.push(core::mem::take(member));
    }
    Ok(())
}

fn extract_me_profile_merkle_binding_impl(
    payload: &LegacyJsonObject,
) -> Result<Option<MeProfileMerkleBinding>, IetfSdJwtVcError> {
    let Some(value) = payload.get(ME_PROFILE_EXTENSION_CLAIM) else {
        return Ok(None);
    };

    if !value.is_object() {
        return Err(IetfSdJwtVcError::InvalidInput);
    }
    let encoded =
        buffa::json::encode_guarded_json(value, crate::sensitive::MAX_SD_JWT_DISCLOSURE_BYTES)
            .map_err(|_| IetfSdJwtVcError::InvalidInput)?;
    let wire = buffa::DecodeOptions::new()
        .with_max_message_size(crate::sensitive::MAX_SD_JWT_DISCLOSURE_BYTES)
        .decode_json_from_slice::<WireMerkleBinding>(&encoded)
        .map_err(|_| IetfSdJwtVcError::InvalidInput)?;
    let binding = MeProfileMerkleBinding {
        merkle_root_b64u: wire.merkle_root.as_ref().to_owned(),
        commitment_alg: wire.alg.as_ref().to_owned(),
    };
    validate_merkle_binding(&binding)?;
    Ok(Some(binding))
}

fn verify_me_profile_merkle_binding_impl(
    payload: &LegacyJsonObject,
    expected_merkle_root: &[u8],
    expected_commitment_alg: &str,
) -> Result<MeProfileMerkleBinding, IetfSdJwtVcError> {
    if expected_merkle_root.len() != MERKLE_ROOT_LEN || expected_commitment_alg.trim().is_empty() {
        return Err(IetfSdJwtVcError::InvalidInput);
    }

    let binding =
        extract_me_profile_merkle_binding(payload)?.ok_or(IetfSdJwtVcError::Verification)?;
    if binding.commitment_alg != expected_commitment_alg {
        return Err(IetfSdJwtVcError::Verification);
    }

    let root = Zeroizing::new(
        codec_base64url::base64url_to_bytes(binding.merkle_root_b64u.as_str()).map_err(
            |error| {
                IetfSdJwtVcError::Upstream(identity_core_primitives::map_codec_error::base64url(
                    error,
                    (IetfSdJwtVcError::InvalidInput).into(),
                ))
            },
        )?,
    );
    if root.as_slice() != expected_merkle_root {
        return Err(IetfSdJwtVcError::Verification);
    }

    Ok(binding)
}

fn validate_merkle_binding(binding: &MeProfileMerkleBinding) -> Result<(), IetfSdJwtVcError> {
    validate_merkle_binding_values(&binding.merkle_root_b64u, &binding.commitment_alg)?;
    let root = Zeroizing::new(
        codec_base64url::base64url_to_bytes(binding.merkle_root_b64u.as_str()).map_err(
            |error| {
                IetfSdJwtVcError::Upstream(identity_core_primitives::map_codec_error::base64url(
                    error,
                    (IetfSdJwtVcError::InvalidInput).into(),
                ))
            },
        )?,
    );
    if root.len() != MERKLE_ROOT_LEN {
        return Err(IetfSdJwtVcError::InvalidInput);
    }
    Ok(())
}

fn validate_merkle_binding_values(
    merkle_root_b64u: &str,
    commitment_alg: &str,
) -> Result<(), IetfSdJwtVcError> {
    if merkle_root_b64u.len() != MERKLE_ROOT_B64U_LEN
        || commitment_alg.trim().is_empty()
        || commitment_alg.len() > MAX_COMMITMENT_ALGORITHM_BYTES
    {
        return Err(IetfSdJwtVcError::InvalidInput);
    }
    Ok(())
}
