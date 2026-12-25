// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    canonicalize_did_cheqd, effective_namespace, generate_did_cheqd, parse_did_cheqd,
    CheqdIdentifierKind, DidCheqdErrorReason,
};

#[test]
fn published_cheqd_uuid_vectors_parse() -> Result<(), Box<dyn std::error::Error>> {
    let cases = [
        (
            "did:cheqd:mainnet:de9786cd-ec53-458c-857c-9342cf264f80",
            Some("mainnet"),
            "de9786cd-ec53-458c-857c-9342cf264f80",
        ),
        (
            "did:cheqd:de9786cd-ec53-458c-857c-9342cf264f80",
            None,
            "de9786cd-ec53-458c-857c-9342cf264f80",
        ),
    ];

    for (did, namespace, unique_id) in cases {
        let parsed = parse_did_cheqd(did)?;
        assert_eq!(parsed.namespace, namespace);
        assert_eq!(parsed.unique_id, unique_id);
        assert_eq!(parsed.kind, CheqdIdentifierKind::Uuid);
        assert_eq!(generate_did_cheqd(parsed.namespace, parsed.unique_id)?, did);
    }
    Ok(())
}

#[test]
fn published_cheqd_indy_style_vectors_parse() -> Result<(), Box<dyn std::error::Error>> {
    let cases = [
        ("did:cheqd:mainnet:TAwT8WVt3dz2DBAifwuSkn", Some("mainnet")),
        ("did:cheqd:testnet:TAwT8WVt3dz2DBAifwuSkn", Some("testnet")),
        ("did:cheqd:TAwT8WVt3dz2DBAifwuSkn", None),
    ];

    for (did, namespace) in cases {
        let parsed = parse_did_cheqd(did)?;
        assert_eq!(parsed.namespace, namespace);
        assert_eq!(parsed.unique_id, "TAwT8WVt3dz2DBAifwuSkn");
        assert_eq!(parsed.kind, CheqdIdentifierKind::IndyStyle);
        assert_eq!(generate_did_cheqd(parsed.namespace, parsed.unique_id)?, did);
    }
    Ok(())
}

#[test]
fn omitted_namespace_defaults_to_mainnet() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        effective_namespace("did:cheqd:de9786cd-ec53-458c-857c-9342cf264f80")?,
        "mainnet"
    );
    Ok(())
}

#[test]
fn did_cheqd_rejects_namespace_with_hyphen() {
    let err = parse_did_cheqd("did:cheqd:test-net:TAwT8WVt3dz2DBAifwuSkn")
        .err()
        .map(|error| error.reason);
    assert_eq!(err, Some(DidCheqdErrorReason::InvalidNamespace));
}

#[test]
fn did_cheqd_rejects_malformed_uuid() {
    let err = parse_did_cheqd("did:cheqd:mainnet:de9786cd-ec53-458c-857c-9342cf264f8x")
        .err()
        .map(|error| error.reason);
    assert_eq!(err, Some(DidCheqdErrorReason::InvalidUniqueIdentifier));
}

#[test]
fn did_cheqd_rejects_noncanonical_uppercase_uuid_hex() {
    for did in [
        "did:cheqd:mainnet:DE9786CD-EC53-458C-857C-9342CF264F80",
        "did:cheqd:de9786cd-ec53-458c-857c-9342cf264F80",
    ] {
        assert_eq!(
            parse_did_cheqd(did).err().map(|error| error.reason),
            Some(DidCheqdErrorReason::InvalidUniqueIdentifier)
        );
    }
    assert_eq!(
        canonicalize_did_cheqd("did:cheqd:mainnet:DE9786CD-EC53-458C-857C-9342CF264F80"),
        Ok("did:cheqd:de9786cd-ec53-458c-857c-9342cf264f80".to_owned())
    );
    assert_eq!(
        canonicalize_did_cheqd("did:cheqd:MAINNET:DE9786CD-EC53-458C-857C-9342CF264F80")
            .err()
            .map(|error| error.reason),
        Some(DidCheqdErrorReason::InvalidNamespace)
    );
}

#[test]
fn did_cheqd_rejects_alphanumeric_values_that_are_not_sixteen_byte_base58() {
    for did in [
        "did:cheqd:mainnet:000000000000000000000",
        "did:cheqd:mainnet:OOOOOOOOOOOOOOOOOOOOOO",
        "did:cheqd:mainnet:1111111111111111111111",
    ] {
        assert_eq!(
            parse_did_cheqd(did).err().map(|error| error.reason),
            Some(DidCheqdErrorReason::InvalidUniqueIdentifier)
        );
    }
}

#[test]
fn did_cheqd_admits_exactly_sixteen_decoded_indy_bytes() -> Result<(), Box<dyn std::error::Error>> {
    for bytes in [
        [0xff; 15].as_slice(),
        [0xff; 16].as_slice(),
        [0xff; 17].as_slice(),
    ] {
        let length = bytes.len();
        let identifier = reallyme_codec::multibase::base58btc_encode(bytes)?;
        let did = format!("did:cheqd:{identifier}");
        let result = parse_did_cheqd(&did);
        if length == 16 {
            assert_eq!(result?.kind, CheqdIdentifierKind::IndyStyle);
        } else {
            assert_eq!(
                result.err().map(|error| error.reason),
                Some(DidCheqdErrorReason::InvalidUniqueIdentifier)
            );
        }
    }
    // A leading zero byte contributes a leading '1' in canonical Base58btc.
    let mut bytes = [0xff; 16];
    let [first, ..] = &mut bytes;
    *first = 0;
    let identifier = reallyme_codec::multibase::base58btc_encode(&bytes)?;
    assert!(identifier.starts_with('1'));
    let did = generate_did_cheqd(Some("mainnet"), &identifier)?;
    assert_eq!(parse_did_cheqd(&did)?.unique_id, identifier);
    Ok(())
}

#[test]
fn did_cheqd_rejects_non_ascii_and_oversized_indy_identifiers() {
    for identifier in ["é".repeat(11), "2".repeat(10_000)] {
        let did = format!("did:cheqd:{identifier}");
        assert_eq!(
            parse_did_cheqd(&did).err().map(|error| error.reason),
            Some(DidCheqdErrorReason::InvalidUniqueIdentifier)
        );
    }
}
