// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Full key-binding records retain the old flattened JSON payload bytes.

#![cfg(feature = "generated")]
#![allow(clippy::unwrap_used)]

use reallyme_ssi_proto::generated::legacy_credential::LegacyMerkleKeyBindingClaims;
use reallyme_ssi_proto::generated::proto::identity::presentation::legacy::v1::LegacyMerkleBinding;

#[test]
fn full_projection_matches_legacy_map_order_presence_and_numeric_date() {
    let extension = LegacyMerkleBinding::default().with_disclosure_set_hash("disclosure-digest");
    let wire = LegacyMerkleKeyBindingClaims::default()
        .with_sd_hash("envelope-digest".to_owned())
        .with_binding(extension)
        .with_aud("https://verifier.example".to_owned())
        .with_nonce("é\nnonce".to_owned())
        .with_iat(u64::MAX);
    let projected = serde_json::to_value(&wire).unwrap();
    let mut original = serde_json::Map::new();
    original.insert("sd_hash".to_owned(), "envelope-digest".into());
    original.insert("disclosure_set_hash".to_owned(), "disclosure-digest".into());
    original.insert("aud".to_owned(), "https://verifier.example".into());
    original.insert("nonce".to_owned(), "é\nnonce".into());
    original.insert("iat".to_owned(), u64::MAX.into());
    assert_eq!(
        serde_json::to_vec(&projected).unwrap(),
        serde_json::to_vec(&original).unwrap()
    );
    assert!(projected.get("binding").is_none());
    assert!(!format!("{wire:?}").contains("é"));
}
