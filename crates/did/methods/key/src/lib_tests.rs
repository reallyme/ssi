// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::multibase::base58btc_encode;

use super::{
    did_key_url, generate_did_key, parse_did_key, DidKeyErrorReason, DidKeyMultibase,
    DidKeyMulticodec,
};

#[test]
fn published_ed25519_did_key_vector_decodes_and_regenerates(
) -> Result<(), Box<dyn std::error::Error>> {
    let did = "did:key:z6Mkf5rGMoatrSj1f4CyvuHBeXJELe9RPdzo2PKGNCKVtZxP";
    let parsed = parse_did_key(did)?;

    assert_eq!(parsed.multibase, DidKeyMultibase::Base58Btc);
    assert_eq!(parsed.multicodec, DidKeyMulticodec::Ed25519);
    assert_eq!(parsed.public_key.len(), 32);
    assert_eq!(
        generate_did_key(parsed.multicodec, &parsed.public_key, parsed.multibase)?,
        did
    );
    assert_eq!(
            did_key_url(did)?,
            "did:key:z6Mkf5rGMoatrSj1f4CyvuHBeXJELe9RPdzo2PKGNCKVtZxP#z6Mkf5rGMoatrSj1f4CyvuHBeXJELe9RPdzo2PKGNCKVtZxP"
        );
    Ok(())
}

#[test]
fn published_did_key_vectors_decode_expected_multicodecs() -> Result<(), Box<dyn std::error::Error>>
{
    let cases = [
        (
            "did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme",
            DidKeyMulticodec::Secp256k1,
            33usize,
        ),
        (
            "did:key:zDnaerx9CtbPJ1q36T5Ln5wYt3MQYeGRG5ehnPAmxcf5mDZpv",
            DidKeyMulticodec::P256,
            33usize,
        ),
        (
            "did:key:z82LkvCwHNreneWpsgPEbV3gu1C6NFJEBg4srfJ5gdxEsMGRJUz2sG9FE42shbn2xkZJh54",
            DidKeyMulticodec::P384,
            49usize,
        ),
    ];

    for (did, codec, len) in cases {
        let parsed = parse_did_key(did)?;
        assert_eq!(parsed.multicodec, codec);
        assert_eq!(parsed.public_key.len(), len);
        assert_eq!(
            generate_did_key(parsed.multicodec, &parsed.public_key, parsed.multibase)?,
            did
        );
    }
    Ok(())
}

#[test]
fn did_key_rejects_base64url_aliases() {
    // This is the Base64 URL encoding of the same multicodec and key bytes as
    // the published `z6Mkf5...` Ed25519 vector above.
    let err = parse_did_key("did:key:u7QEJX5oaWV3edV2CeGhkrQPfpaT71ogyVmNk4rZeE8yeRA")
        .err()
        .map(|error| error.reason);
    assert_eq!(err, Some(DidKeyErrorReason::UnsupportedMultibase));
}

#[test]
fn did_key_rejects_non_minimal_multicodec_varint() -> Result<(), Box<dyn std::error::Error>> {
    // 0xed encoded minimally is [0xed, 0x01]; [0xed, 0x81, 0x00] is a non-minimal alias.
    let mut bytes = vec![0xed, 0x81, 0x00];
    bytes.extend_from_slice(&[0x42u8; 32]);
    let did = format!("did:key:z{}", base58btc_encode(&bytes)?);
    let err = parse_did_key(&did).err().map(|error| error.reason);
    assert_eq!(err, Some(DidKeyErrorReason::InvalidVarint));
    Ok(())
}

#[test]
fn did_key_rejects_oversized_identifier_before_decoding() {
    let did = format!("did:key:z{}", "2".repeat(10_000));
    let err = parse_did_key(&did).err().map(|error| error.reason);
    assert_eq!(err, Some(DidKeyErrorReason::IdentifierTooLong));
}

#[test]
fn did_key_rejects_invalid_public_key_length() {
    let err = generate_did_key(
        DidKeyMulticodec::Ed25519,
        &[0x22u8; 31],
        DidKeyMultibase::Base58Btc,
    )
    .err()
    .map(|error| error.reason);
    assert_eq!(err, Some(DidKeyErrorReason::InvalidPublicKeyLength));
}

#[test]
fn did_key_rejects_unsupported_multibase_prefix() {
    let err = parse_did_key("did:key:mabc")
        .err()
        .map(|error| error.reason);
    assert_eq!(err, Some(DidKeyErrorReason::UnsupportedMultibase));
}

#[test]
fn did_key_rejects_compressed_curve_bytes_that_are_not_a_curve_point() {
    let mut invalid = [0u8; 33];
    let [first, ..] = &mut invalid;
    *first = 4;
    let error = generate_did_key(DidKeyMulticodec::P256, &invalid, DidKeyMultibase::Base58Btc)
        .err()
        .map(|error| error.reason);
    assert_eq!(error, Some(DidKeyErrorReason::InvalidPublicKey));
}

#[test]
fn did_key_x25519_round_trips_zero_prefixed_public_bytes() -> Result<(), Box<dyn std::error::Error>>
{
    let mut public_key = [0x42; 32];
    let [first, ..] = &mut public_key;
    *first = 0;
    let did = generate_did_key(
        DidKeyMulticodec::X25519,
        &public_key,
        DidKeyMultibase::Base58Btc,
    )?;
    let parsed = parse_did_key(&did)?;
    assert_eq!(parsed.multicodec, DidKeyMulticodec::X25519);
    assert_eq!(parsed.public_key, public_key);
    assert_eq!(
        generate_did_key(parsed.multicodec, &parsed.public_key, parsed.multibase)?,
        did
    );
    Ok(())
}

#[test]
fn did_key_rejects_malformed_and_unregistered_prefixes() -> Result<(), Box<dyn std::error::Error>> {
    let cases: &[&[u8]] = &[
        &[0xed],
        &[0xed, 0x81, 0],
        &[0x80, 0],
        &[0xff, 0x7f],
        &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2],
    ];
    for bytes in cases {
        let did = format!("did:key:z{}", base58btc_encode(bytes)?);
        assert_eq!(
            parse_did_key(&did).err().map(|error| error.reason),
            Some(DidKeyErrorReason::InvalidVarint)
        );
    }
    Ok(())
}

#[test]
fn did_key_rejects_registered_codecs_outside_its_public_key_profile(
) -> Result<(), Box<dyn std::error::Error>> {
    for name in ["sha2-256", "ed25519-priv"] {
        let codec = reallyme_codec::multicodec::prefix_for_name(name)?;
        let mut bytes = codec.prefix().to_vec();
        bytes.extend_from_slice(&[0x42; 32]);
        let did = format!("did:key:z{}", base58btc_encode(&bytes)?);
        assert_eq!(
            parse_did_key(&did).err().map(|error| error.reason),
            Some(DidKeyErrorReason::UnsupportedMulticodec)
        );
    }
    Ok(())
}

#[test]
fn did_key_rejects_empty_and_invalid_base58_identifiers() {
    for (did, reason) in [
        ("did:key:", DidKeyErrorReason::EmptyIdentifier),
        ("did:key:z", DidKeyErrorReason::EmptyIdentifier),
        ("did:key:z0OIl", DidKeyErrorReason::InvalidBase58),
        ("did:key:zé", DidKeyErrorReason::InvalidBase58),
    ] {
        assert_eq!(
            parse_did_key(did).err().map(|error| error.reason),
            Some(reason)
        );
    }
}

#[test]
fn did_key_validates_key_length_after_shared_prefix_lookup(
) -> Result<(), Box<dyn std::error::Error>> {
    let codec = reallyme_codec::multicodec::prefix_for_name("ed25519-pub")?;
    for length in [0, 31, 33] {
        let mut bytes = codec.prefix().to_vec();
        bytes.extend(std::iter::repeat_n(0x42, length));
        let did = format!("did:key:z{}", base58btc_encode(&bytes)?);
        assert_eq!(
            parse_did_key(&did).err().map(|error| error.reason),
            Some(DidKeyErrorReason::InvalidPublicKeyLength)
        );
    }
    Ok(())
}

#[test]
fn shared_ed25519_validation_rejects_identity_and_noncanonical_points() {
    let mut identity = [0; 32];
    let [first, ..] = &mut identity;
    *first = 1;
    let mut alias = [0xff; 32];
    let [first, .., last] = &mut alias;
    *first = 0xee;
    *last = 0x7f;
    for public_key in [[0; 32], identity, alias, [0xff; 32]] {
        assert_eq!(
            generate_did_key(
                DidKeyMulticodec::Ed25519,
                &public_key,
                DidKeyMultibase::Base58Btc
            )
            .err()
            .map(|error| error.reason),
            Some(DidKeyErrorReason::InvalidPublicKey)
        );
    }
}
