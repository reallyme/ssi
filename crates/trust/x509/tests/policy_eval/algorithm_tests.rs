// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[test]
fn qwac_policy_rejects_unapproved_typed_key_and_signature_algorithms() {
    let policy = eu_policy(EuPreset::Qwac);
    let now = OffsetDateTime::UNIX_EPOCH + time::Duration::days(10);

    let mut unapproved_key = mk_leaf();
    unapproved_key.profile.public_key = PublicKeyProfile::Dsa { bits: 3072 };
    assert_eq!(IdentityReason::from(screen_chain_policy_only_no_path_validation(
            &X509Chain {
                certs: vec![unapproved_key],
            },
            now,
            &policy,
        )
        .unwrap_err()), IdentityReason::from(X509Error::PolicyFailed(X509PolicyFailure::WeakPublicKey)));

    let mut unapproved_signature = mk_leaf();
    unapproved_signature.profile.signature_algorithm = SignatureAlgorithm::Ed25519;
    assert_eq!(IdentityReason::from(screen_chain_policy_only_no_path_validation(
            &X509Chain {
                certs: vec![unapproved_signature],
            },
            now,
            &policy,
        )
        .unwrap_err()), IdentityReason::from(X509Error::PolicyFailed(X509PolicyFailure::SignatureAlgorithmNotAllowed)));
}

#[test]
fn trusted_list_signer_policy_rejects_a_weak_intermediate() {
    let mut intermediate = mk_intermediate();
    intermediate.profile.public_key = PublicKeyProfile::Rsa { bits: 1_024 };
    let chain = X509Chain {
        certs: vec![mk_leaf(), intermediate, mk_intermediate()],
    };
    let now = OffsetDateTime::UNIX_EPOCH + time::Duration::days(10);

    assert_eq!((screen_chain_policy_only_no_path_validation(&chain, now, &tsl_signer_policy())).err().map(IdentityReason::from), Some(IdentityReason::from(X509Error::PolicyFailed(X509PolicyFailure::WeakPublicKey))));
}
