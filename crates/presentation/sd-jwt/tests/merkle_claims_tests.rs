// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exercise the decoded JWT shape independently of JOSE signature checks.

use reallyme_ssi_proto::generated::legacy_credential::{
    MerkleHolderClaims, MerkleIssuerClaims, MerkleProtectedHeader,
};

#[test]
fn issuer_dates_distinguish_absence_from_invalid_values() -> Result<(), serde_json::Error> {
    let claims: MerkleIssuerClaims =
        serde_json::from_str(r#"{"sd_hash":"example","exp":9999999999,"nbf":1}"#)?;
    assert_eq!(claims.exp, Some(9_999_999_999));
    assert_eq!(claims.nbf, Some(1));
    assert_eq!(claims.iat, None);
    for input in [
        r#"{"sd_hash":"x","iat":null}"#,
        r#"{"sd_hash":"x","exp":-1}"#,
        r#"{"sd_hash":"x","nbf":"1"}"#,
        r#"{"sd_hash":"x","exp":1.1}"#,
        r#"{"sd_hash":"x","exp":18446744073709551616}"#,
        r#"{"sd_hash":"x","sd_hash":"y"}"#,
    ] {
        assert!(serde_json::from_str::<MerkleIssuerClaims>(input).is_err());
    }
    Ok(())
}

#[test]
fn holder_audiences_are_strings_and_never_coerced() -> Result<(), serde_json::Error> {
    let claims: MerkleHolderClaims = serde_json::from_str(
        r#"{"sd_hash":"x","aud":["a","b"],"nonce":"n","iat":4,"disclosure_set_hash":"y"}"#,
    )?;
    assert_eq!(claims.aud.len(), 2);
    assert_eq!(claims.iat, Some(4));
    for input in [
        r#"{"sd_hash":"x","aud":["a",false],"nonce":"n"}"#,
        r#"{"sd_hash":"x","aud":[["a"]],"nonce":"n"}"#,
        r#"{"sd_hash":"x","aud":"a","nonce":"n","iat":null}"#,
        r#"{"sd_hash":"x","aud":"a","nonce":"n","nonce":"m"}"#,
        r#"{"sd_hash":"x","aud":"a","nonce":"n","disclosure_set_hash":null}"#,
    ] {
        assert!(serde_json::from_str::<MerkleHolderClaims>(input).is_err());
    }
    Ok(())
}

#[test]
fn holder_key_id_must_be_unambiguous() -> Result<(), serde_json::Error> {
    let header: MerkleProtectedHeader =
        serde_json::from_str(r#"{"alg":"EdDSA","kid":"key-id","typ":"kb+jwt"}"#)?;
    assert_eq!(header.kid.as_ref().map(|id| id.as_str()), Some("key-id"));
    for input in [
        r#"{"alg":"EdDSA","kid":null}"#,
        r#"{"alg":"EdDSA","kid":1}"#,
        r#"{"alg":"EdDSA","kid":"a","kid":"b"}"#,
        r#"{"alg":"EdDSA","alg":"ES256"}"#,
    ] {
        assert!(serde_json::from_str::<MerkleProtectedHeader>(input).is_err());
    }
    Ok(())
}
