// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(missing_docs, clippy::expect_used, clippy::unwrap_used)]
//! Test coverage for this crate.

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use std::collections::BTreeMap;

use reallyme_codec::multikey::encode_multikey;
use reallyme_keys::{ExportedKeySet, ExportedPrivateKey, KeySet, KeySetError};

fn public_key(seed: u8) -> String {
    let (public, _private) =
        reallyme_crypto::ed25519::generate_ed25519_keypair_from_seed(&[seed; 32])
            .expect("test seed should derive an Ed25519 key pair");
    encode_multikey("ed25519-pub", &public).expect("test public key should encode")
}

fn private_key(seed: u8) -> Vec<u8> {
    vec![seed; 32]
}

#[test]
fn slh_dsa_key_pairs_require_matching_private_seeds_and_public_key() {
    use identity_core_primitives::{did_multikey::encode_slh_did_multikey, Algorithm};
    use reallyme_crypto::{core::Algorithm as CryptoAlgorithm, dispatch::generate_keypair};

    for (algorithm, crypto_algorithm) in [
        (Algorithm::SlhDsaSha2_128s, CryptoAlgorithm::SlhDsaSha2_128s),
        (Algorithm::SlhDsaSha2_256s, CryptoAlgorithm::SlhDsaSha2_256s),
    ] {
        let (public, secret) = generate_keypair(crypto_algorithm).unwrap();
        let multikey = encode_slh_did_multikey(algorithm, &public).unwrap();
        let mut mismatched = secret.clone();
        *mismatched.first_mut().unwrap() ^= 1;
        let mut key_set = KeySet::new();
        key_set
            .put_key_zeroizing("#root", secret, multikey.clone())
            .unwrap();
        assert_eq!(
            IdentityReason::from(
                key_set
                    .put_key_zeroizing("#root", mismatched, multikey.clone())
                    .unwrap_err()
            ),
            IdentityReason::from(KeySetError::KeyPairMismatch)
        );
        assert_eq!(key_set.get_public("#root").unwrap(), multikey);
    }
}

#[test]
fn insert_and_retrieve_keys() {
    let mut key_set = KeySet::new();
    let public = public_key(1);

    key_set
        .put_key("#k1", private_key(1), public.clone())
        .expect("valid key pair should insert");

    assert_eq!(
        key_set
            .private_key("#k1")
            .expect("private key should exist")
            .expose_secret(),
        private_key(1).as_slice()
    );
    assert_eq!(
        key_set
            .get_private("#k1")
            .expect("private key copy should succeed")
            .as_slice(),
        private_key(1).as_slice()
    );
    assert_eq!(
        key_set.get_public("#k1").expect("public key should exist"),
        public
    );
}

#[test]
fn missing_keys_return_typed_errors() {
    let key_set = KeySet::new();

    assert_eq!(
        IdentityReason::from(
            key_set
                .get_private("#missing")
                .expect_err("missing private key should fail")
        ),
        IdentityReason::from(KeySetError::MissingPrivateKey)
    );
    assert_eq!(
        IdentityReason::from(
            key_set
                .get_public("#missing")
                .expect_err("missing public key should fail")
        ),
        IdentityReason::from(KeySetError::MissingPublicKey)
    );
}

#[test]
fn invalid_inputs_are_rejected() {
    let mut key_set = KeySet::new();
    let public = public_key(1);

    assert_eq!(
        IdentityReason::from(
            key_set
                .put_key("", private_key(1), public.clone())
                .expect_err("empty verification method id should fail")
        ),
        IdentityReason::from(KeySetError::InvalidVerificationMethodId)
    );
    assert_eq!(
        IdentityReason::from(
            key_set
                .put_key("#bad", Vec::new(), public.clone())
                .expect_err("empty private key should fail")
        ),
        IdentityReason::from(KeySetError::InvalidPrivateKeyMaterial)
    );
    assert_eq!(
        IdentityReason::from(
            key_set
                .put_key("#bad", private_key(1), "not-multibase")
                .expect_err("non-multibase public key should fail")
        ),
        IdentityReason::from(KeySetError::InvalidPublicKeyMultibase)
    );
    assert_eq!(
        IdentityReason::from(
            key_set
                .put_public("#bad\n", public.clone())
                .expect_err("control characters in ids should fail")
        ),
        IdentityReason::from(KeySetError::InvalidVerificationMethodId)
    );
    assert_eq!(
        IdentityReason::from(
            key_set
                .put_public("#bidi\u{202e}", public)
                .expect_err("format controls in ids should fail")
        ),
        IdentityReason::from(KeySetError::InvalidVerificationMethodId)
    );
    assert_eq!(
        IdentityReason::from(
            key_set
                .put_public("#bad-public", "zzzz")
                .expect_err("invalid base58/multikey public key should fail")
        ),
        IdentityReason::from(KeySetError::InvalidPublicKeyMultibase)
    );
}

#[test]
fn oversized_inputs_are_rejected() {
    let mut key_set = KeySet::new();
    let public = public_key(1);

    let oversized_id = "#".repeat(1_025);
    let oversized_private_key = vec![1; (16 * 1024) + 1];
    let oversized_public_key = format!("z{}", "a".repeat(32 * 1024));

    assert_eq!(
        IdentityReason::from(
            key_set
                .put_key(oversized_id, private_key(1), public.clone())
                .expect_err("oversized verification method id should fail")
        ),
        IdentityReason::from(KeySetError::InvalidVerificationMethodId)
    );
    assert_eq!(
        IdentityReason::from(
            key_set
                .put_key("#large-private", oversized_private_key, public)
                .expect_err("oversized private key should fail")
        ),
        IdentityReason::from(KeySetError::InvalidPrivateKeyMaterial)
    );
    assert_eq!(
        IdentityReason::from(
            key_set
                .put_public("#large-public", oversized_public_key)
                .expect_err("oversized public key should fail")
        ),
        IdentityReason::from(KeySetError::InvalidPublicKeyMultibase)
    );
}

#[test]
fn put_public_only_stores_public_key() {
    let mut key_set = KeySet::new();
    let public = public_key(1);

    key_set
        .put_public("#k1", public.clone())
        .expect("valid public key should insert");

    assert_eq!(
        IdentityReason::from(
            key_set
                .get_private("#k1")
                .expect_err("public-only entry should not have private material")
        ),
        IdentityReason::from(KeySetError::MissingPrivateKey)
    );
    assert_eq!(
        key_set.get_public("#k1").expect("public key should exist"),
        public
    );
}

#[test]
fn copy_into_is_deep_copy() {
    let mut source = KeySet::new();
    let public_a = public_key(10);
    let public_b = public_key(11);
    source
        .put_key("#k1", private_key(10), public_a.clone())
        .expect("valid source key should insert");

    let mut target = KeySet::new();
    source.copy_into(&mut target);

    assert_eq!(
        target
            .get_private("#k1")
            .expect("copied private key should exist")
            .as_slice(),
        private_key(10).as_slice()
    );
    assert_eq!(
        target
            .get_public("#k1")
            .expect("copied public key should exist"),
        public_a
    );

    source
        .put_key("#k1", private_key(11), public_b)
        .expect("valid overwrite should succeed");

    assert_eq!(
        target
            .get_private("#k1")
            .expect("target private key should remain unchanged")
            .as_slice(),
        private_key(10).as_slice()
    );
    assert_eq!(
        target
            .get_public("#k1")
            .expect("target public key should remain unchanged"),
        public_a
    );
}

#[test]
fn trim_to_vms_removes_unlisted_keys() {
    let mut key_set = KeySet::new();
    let public_1 = public_key(1);
    let public_2 = public_key(2);
    let public_3 = public_key(3);

    key_set
        .put_key("#k1", private_key(1), public_1)
        .expect("valid key should insert");
    key_set
        .put_key("#k2", private_key(2), public_2)
        .expect("valid key should insert");
    key_set
        .put_key("#k3", private_key(3), public_3)
        .expect("valid key should insert");

    key_set
        .trim_to_vms(&["#k1".to_owned(), "#k3".to_owned()])
        .expect("valid trim ids should succeed");

    assert_eq!(
        key_set
            .get_private("#k1")
            .expect("kept private key should exist")
            .as_slice(),
        private_key(1).as_slice()
    );
    assert_eq!(
        key_set
            .get_private("#k3")
            .expect("kept private key should exist")
            .as_slice(),
        private_key(3).as_slice()
    );

    assert_eq!(
        IdentityReason::from(
            key_set
                .get_private("#k2")
                .expect_err("trimmed private key should be missing")
        ),
        IdentityReason::from(KeySetError::MissingPrivateKey)
    );
    assert_eq!(
        IdentityReason::from(
            key_set
                .get_public("#k2")
                .expect_err("trimmed public key should be missing")
        ),
        IdentityReason::from(KeySetError::MissingPublicKey)
    );
}

#[test]
fn trim_to_vms_resolves_absolute_did_url_to_local_fragment() {
    let mut key_set = KeySet::new();
    key_set
        .put_key("#k1", private_key(1), public_key(1))
        .expect("valid key should insert");
    key_set
        .put_key("#k2", private_key(2), public_key(2))
        .expect("valid key should insert");

    key_set
        .trim_to_vms(&["did:me:example#k1".to_owned()])
        .expect("absolute DID URL should select local fragment");

    assert!(key_set.get_private("#k1").is_ok());
    assert_eq!(
        (key_set.get_private("#k2")).err().map(IdentityReason::from),
        Some(IdentityReason::from(KeySetError::MissingPrivateKey))
    );
}

#[test]
fn export_and_import_roundtrip() {
    let mut original = KeySet::new();
    let public_1 = public_key(1);
    let public_2 = public_key(2);
    original
        .put_key("#k1", private_key(1), public_1.clone())
        .expect("valid key should insert");
    original
        .put_public("#k2", public_2.clone())
        .expect("valid public key should insert");

    let exported = original.export();
    let imported = KeySet::import(exported).expect("valid export should import");

    assert_eq!(
        imported
            .get_private("#k1")
            .expect("imported private key should exist")
            .as_slice(),
        private_key(1).as_slice()
    );
    assert_eq!(
        imported
            .get_public("#k1")
            .expect("imported public key should exist"),
        public_1
    );

    assert_eq!(
        IdentityReason::from(
            imported
                .get_private("#k2")
                .expect_err("public-only key should not gain private material")
        ),
        IdentityReason::from(KeySetError::MissingPrivateKey)
    );
    assert_eq!(
        imported
            .get_public("#k2")
            .expect("imported public-only key should exist"),
        public_2
    );
}

#[test]
fn import_rejects_invalid_private_base64() {
    let mut private = BTreeMap::new();
    private.insert(
        "#k1".to_owned(),
        ExportedPrivateKey::new("not base64".to_owned()),
    );

    let exported = ExportedKeySet {
        private,
        public: BTreeMap::from([("#k1".to_owned(), public_key(1))]),
    };

    assert_eq!(
        IdentityReason::from(
            KeySet::import(exported).expect_err("malformed base64 should fail import")
        ),
        IdentityReason::from(KeySetError::InvalidPrivateKeyEncoding)
    );
}

#[test]
fn key_pair_mismatches_are_rejected_without_partial_insertion() {
    let mut key_set = KeySet::new();

    assert_eq!(
        (key_set.put_key("#k1", private_key(1), public_key(2)))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(KeySetError::KeyPairMismatch))
    );
    assert_eq!(
        (key_set.private_key("#k1").map(|_| ()))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(KeySetError::MissingPrivateKey))
    );
    assert_eq!(
        (key_set.public_key("#k1").map(|_| ()))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(KeySetError::MissingPublicKey))
    );
}

#[test]
fn import_requires_and_validates_the_public_half_of_every_private_key() {
    let private = BTreeMap::from([(
        "#k1".to_owned(),
        ExportedPrivateKey::new(reallyme_codec::base64::bytes_to_base64(&private_key(1))),
    )]);
    let without_public = ExportedKeySet {
        private,
        public: BTreeMap::new(),
    };

    assert_eq!(
        IdentityReason::from(
            KeySet::import(without_public).expect_err("missing public half must fail")
        ),
        IdentityReason::from(KeySetError::MissingPublicKey)
    );

    let private = BTreeMap::from([(
        "#k1".to_owned(),
        ExportedPrivateKey::new(reallyme_codec::base64::bytes_to_base64(&private_key(1))),
    )]);
    let mismatched = ExportedKeySet {
        private,
        public: BTreeMap::from([("#k1".to_owned(), public_key(2))]),
    };

    assert_eq!(
        IdentityReason::from(
            KeySet::import(mismatched).expect_err("mismatched key pair must fail")
        ),
        IdentityReason::from(KeySetError::KeyPairMismatch)
    );
}

#[test]
fn replacing_public_material_removes_a_stale_private_half() {
    let mut key_set = KeySet::new();
    key_set
        .put_key("#k1", private_key(1), public_key(1))
        .expect("matching key pair should insert");

    key_set
        .put_public("#k1", public_key(2))
        .expect("replacement public key should insert");

    assert_eq!(
        (key_set.private_key("#k1").map(|_| ()))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(KeySetError::MissingPrivateKey))
    );
    assert_eq!(
        key_set.get_public("#k1").expect("public key should exist"),
        public_key(2)
    );
}

#[test]
fn exported_key_set_json_rejects_duplicate_identifiers_and_fields() {
    let duplicate_private = r##"{"private":{"#k1":"AQ==","#k1":"Ag=="},"public":{}}"##;
    let duplicate_public = r##"{"private":{},"public":{"#k1":"z6Mk","#k1":"z6Mk"}}"##;
    let duplicate_field = r#"{"private":{},"private":{},"public":{}}"#;

    assert!(ExportedKeySet::from_json(duplicate_private).is_err());
    assert!(ExportedKeySet::from_json(duplicate_public).is_err());
    assert!(ExportedKeySet::from_json(duplicate_field).is_err());
}

#[test]
fn exported_key_set_json_rejects_encoded_values_over_the_boundary_limit() {
    let oversized_private = "A".repeat(21_849);
    let private_json = format!(r##"{{"private":{{"#k1":"{oversized_private}"}},"public":{{}}}}"##);
    let oversized_public = "z".repeat((32 * 1_024) + 1);
    let public_json = format!(r##"{{"private":{{}},"public":{{"#k1":"{oversized_public}"}}}}"##);

    assert!(ExportedKeySet::from_json(&private_json).is_err());
    assert!(ExportedKeySet::from_json(&public_json).is_err());
}

#[test]
fn export_serializes_deterministically() {
    let mut first = KeySet::new();
    first
        .put_key("#b", private_key(2), public_key(2))
        .expect("valid key should insert");
    first
        .put_key("#a", private_key(1), public_key(1))
        .expect("valid key should insert");

    let mut second = KeySet::new();
    second
        .put_key("#a", private_key(1), public_key(1))
        .expect("valid key should insert");
    second
        .put_key("#b", private_key(2), public_key(2))
        .expect("valid key should insert");

    let first_json = first
        .export()
        .to_json()
        .expect("exported key set should serialize");
    let second_json = second
        .export()
        .to_json()
        .expect("exported key set should serialize");

    assert_eq!(first_json, second_json);
}

#[test]
fn debug_output_redacts_private_material() {
    let mut key_set = KeySet::new();
    let public = public_key(7);
    key_set
        .put_key("#k1", private_key(7), public.clone())
        .expect("valid key should insert");

    let key_set_debug = format!("{key_set:?}");
    let exported_debug = format!("{:?}", key_set.export());

    assert!(key_set_debug.contains("private_key_count"));
    assert!(!key_set_debug.contains("7"));
    assert!(!key_set_debug.contains(&public));
    assert!(exported_debug.contains("private_key_count"));
    assert!(!exported_debug.contains("BwgJ"));
}

#[test]
fn rejected_put_key_leaves_no_private_material_behind() {
    let mut key_set = KeySet::new();

    assert_eq!(
        (key_set.put_key("bad id\n", private_key(40), public_key(40)))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(
            KeySetError::InvalidVerificationMethodId
        ))
    );
    assert_eq!(
        (key_set.put_key("#k1", private_key(1), "not-a-multikey"))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(KeySetError::InvalidPublicKeyMultibase))
    );
    assert_eq!(
        (key_set.private_key("#k1").map(|_| ()))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(KeySetError::MissingPrivateKey))
    );
    assert_eq!(
        (key_set.public_key("#k1").map(|_| ()))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(KeySetError::MissingPublicKey))
    );
}

#[test]
fn key_export_preserves_both_maps_order_escaping_and_empty_maps() {
    let empty = ExportedKeySet {
        private: BTreeMap::new(),
        public: BTreeMap::new(),
    };
    assert_eq!(&*empty.to_json().unwrap(), r#"{"private":{},"public":{}}"#);
    let fixture = r##"{"private":{"#a":"AQ==","#b":"Ag=="},"public":{"#a":"zA","#b":"zB"}}"##;
    let parsed = ExportedKeySet::from_json(fixture).unwrap();
    assert_eq!(&*parsed.to_json().unwrap(), fixture);
    let escaped = r#"{"private":{},"public":{"a\"b":"a\nb"}}"#;
    let parsed = ExportedKeySet::from_json(escaped).unwrap();
    assert_eq!(&*parsed.to_json().unwrap(), escaped);

    for invalid in [
        r#"{"private":{}}"#,
        r#"{"private":null,"public":{}}"#,
        r#"{"private":[],"public":{}}"#,
        r#"{"private":{"a":false},"public":{}}"#,
        r#"{"private":{},"public":{},"unknown":{}}"#,
    ] {
        assert!(ExportedKeySet::from_json(invalid).is_err());
    }
}

#[test]
fn raw_key_export_requires_string_maps_and_bounds_both_directions() {
    for invalid in [
        r##"{"private":{"#vm":true},"public":{}}"##,
        r##"{"private":{},"public":{"#vm":[]}}"##,
        r##"{"private":{},"public":{"#vm":{"key":"value"}}}"##,
        r#"{"private":null,"public":{}}"#,
        r##"{"private":{},"public":{"#vm":null}}"##,
        r#"{"private":{}}"#,
    ] {
        assert!(ExportedKeySet::from_json(invalid).is_err());
    }
    let mut exported = ExportedKeySet {
        private: Default::default(),
        public: Default::default(),
    };
    exported.private.insert(
        "#key".to_owned(),
        ExportedPrivateKey::new("x".repeat(21_849)),
    );
    assert_eq!(
        (exported.to_json()).err().map(IdentityReason::from),
        Some(IdentityReason::from(KeySetError::SerializationFailed))
    );
}

#[test]
fn key_export_rejects_escaped_duplicates_and_nested_maps() {
    for malformed in [
        r#"{"private":{"a":"a","\u0061":"b"},"public":{}}"#,
        r#"{"private":{},"priv\u0061te":{},"public":{}}"#,
        r#"{"private":{},"public":{"x":{"body":"a"}}}"#,
        r#"{"private":{},"public":{}}{}"#,
    ] {
        assert!(ExportedKeySet::from_json(malformed).is_err());
    }
}
