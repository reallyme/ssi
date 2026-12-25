// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::Message;
use reallyme_codec::{base64::bytes_to_base64, multikey::encode_multikey};
use reallyme_crypto::{
    core::Algorithm,
    dispatch::{sign, verify},
    p256::generate_p256_keypair_from_secret_key,
};
use zeroize::Zeroizing;

use super::MAX_SINGLE_KEY_PROTOBUF_BYTES;
use crate::generated::identity::keys::v1::KeySetExport;
use crate::{KeySet, KeySetError, PublicKeyMultibase, VerificationMethodId};

const TEST_METHOD: &str = "#assert";
const TEST_MESSAGE: &[u8] = b"portable assertion key round trip";

fn key_pair(seed: u8) -> Result<(PublicKeyMultibase, Zeroizing<Vec<u8>>), KeySetError> {
    let secret = Zeroizing::new([seed; 32]);
    let (public, material) = generate_p256_keypair_from_secret_key(&secret)
        .map_err(|_| KeySetError::InvalidPrivateKeyMaterial)?;
    let multikey =
        encode_multikey("p256-pub", &public).map_err(|_| KeySetError::InvalidPublicKeyMultibase)?;
    Ok((PublicKeyMultibase::new(multikey)?, material))
}

#[test]
fn portable_single_key_round_trips_and_signs_for_the_selected_method() -> Result<(), KeySetError> {
    let method = VerificationMethodId::new(TEST_METHOD)?;
    let (public, secret) = key_pair(1)?;
    let mut original = KeySet::new();
    original.put_key_zeroizing(method.as_str(), secret, public.as_str())?;
    let (other_public, other_secret) = key_pair(2)?;
    original.put_key_zeroizing("#other", other_secret, other_public.as_str())?;
    let encoded = original.export_single_key_protobuf(&method)?;
    drop(original);

    let imported = KeySet::import_single_key_protobuf(&encoded, &method, &public)?;
    assert_eq!(
        imported.private_key("#other").err(),
        Some(KeySetError::MissingPrivateKey)
    );
    let private = imported.private_key(method.as_str())?;
    let signature = sign(Algorithm::P256, private.expose_secret(), TEST_MESSAGE)
        .map_err(|_| KeySetError::InvalidPrivateKeyMaterial)?;
    let public_key = reallyme_codec::multikey::parse_multikey(public.as_str())
        .map_err(|_| KeySetError::InvalidPublicKeyMultibase)?;
    assert!(verify(
        Algorithm::P256,
        public_key.public_key(),
        TEST_MESSAGE,
        &signature
    )
    .is_ok());
    assert_eq!(imported.public_key(method.as_str())?, public.as_str());
    assert!(reallyme_crypto::operations::constant_time::equal(
        &imported.export_single_key_protobuf(&method)?,
        &encoded
    ));
    Ok(())
}

#[test]
fn portable_single_key_rejects_the_wrong_authoritative_method_or_public_key(
) -> Result<(), KeySetError> {
    let method = VerificationMethodId::new(TEST_METHOD)?;
    let different_method = VerificationMethodId::new("#different")?;
    let (public, private) = key_pair(1)?;
    let (different_public, _) = key_pair(2)?;
    let mut key_set = KeySet::new();
    key_set.put_key_zeroizing(method.as_str(), private, public.as_str())?;
    let encoded = key_set.export_single_key_protobuf(&method)?;
    assert_eq!(
        KeySet::import_single_key_protobuf(&encoded, &different_method, &public).err(),
        Some(KeySetError::InvalidVerificationMethodId)
    );
    assert_eq!(
        KeySet::import_single_key_protobuf(&encoded, &method, &different_public).err(),
        Some(KeySetError::KeyPairMismatch)
    );
    Ok(())
}

#[test]
fn portable_single_key_rejects_substituted_private_material() -> Result<(), KeySetError> {
    let method = VerificationMethodId::new(TEST_METHOD)?;
    let (public, _) = key_pair(1)?;
    let (_, substituted) = key_pair(2)?;
    let mut export = KeySetExport::default();
    export
        .public
        .insert(method.as_str().into(), public.as_str().into());
    export
        .private
        .insert(method.as_str().into(), bytes_to_base64(&substituted).into());
    let encoded = Zeroizing::new(
        export
            .try_encode_to_vec()
            .map_err(|_| KeySetError::SerializationFailed)?,
    );
    assert_eq!(
        KeySet::import_single_key_protobuf(&encoded, &method, &public).err(),
        Some(KeySetError::KeyPairMismatch)
    );
    Ok(())
}

#[test]
fn portable_single_key_rejects_noncanonical_and_oversized_protobuf() -> Result<(), KeySetError> {
    let method = VerificationMethodId::new(TEST_METHOD)?;
    let (public, private) = key_pair(1)?;
    let mut key_set = KeySet::new();
    key_set.put_key_zeroizing(method.as_str(), private, public.as_str())?;
    let valid = key_set.export_single_key_protobuf(&method)?;

    let duplicate = Zeroizing::new([valid.as_slice(), valid.as_slice()].concat());
    let unknown = Zeroizing::new([valid.as_slice(), &[0x18, 0x01]].concat());
    let truncated = valid.get(..16).ok_or(KeySetError::SerializationFailed)?;
    let oversized_size = MAX_SINGLE_KEY_PROTOBUF_BYTES
        .checked_add(1)
        .ok_or(KeySetError::SerializationFailed)?;
    let mut oversized = Vec::new();
    oversized
        .try_reserve_exact(oversized_size)
        .map_err(|_| KeySetError::SerializationFailed)?;
    oversized.resize(oversized_size, 0);
    for invalid in [
        duplicate.as_slice(),
        unknown.as_slice(),
        truncated,
        &oversized,
        &[],
    ] {
        assert_eq!(
            KeySet::import_single_key_protobuf(invalid, &method, &public).err(),
            Some(KeySetError::InvalidPortableKeySetEncoding)
        );
    }
    Ok(())
}
