// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compatibility tests for the public disclosure policy JSON.

use reallyme_disclosure_policy::{PredicateOperand, RequiredClaim, VpPolicy};
use reallyme_vp_core::DisclosureMode;

#[test]
fn policy_keeps_the_original_field_order_and_optional_values() -> Result<(), serde_json::Error> {
    let mut policy = VpPolicy::default();
    let default_json = concat!(
        r#"{"allowed_issuer_algorithms":["Ed25519","P256","Secp256k1"],"#,
        r#""allowed_holder_algorithms":["Ed25519","P256","Secp256k1"],"#,
        r#""allow_sd_jwt":true,"allow_zk":true,"allow_mdoc":false,"#,
        r#""required_claims":[],"allowed_claimsets":null,"require_status":true,"#,
        r#""max_status_age_seconds":null,"require_qeaa":false,"min_qeaa_profile":null,"#,
        r#""min_identity_proofing_level":null}"#,
    );
    assert_eq!(serde_json::to_string(&policy)?, default_json);
    assert_eq!(serde_json::from_str::<VpPolicy>(default_json)?, policy);
    let omitted = default_json.replace(r#""allowed_claimsets":null,"#, "");
    assert_eq!(serde_json::from_str::<VpPolicy>(&omitted)?, policy);
    let tagged_algorithms = default_json.replace(r#""P256""#, r#"{"P256":null}"#);
    assert_eq!(
        serde_json::from_str::<VpPolicy>(&tagged_algorithms)?,
        policy
    );

    policy = policy.require_claim_with_operand(
        "date.of.birth",
        DisclosureMode::Gte,
        PredicateOperand::Threshold(18),
    );
    policy.allowed_claimsets = Some(Vec::new());
    policy.min_qeaa_profile = Some("qualified".to_owned());
    policy.max_status_age_seconds = Some(u64::MAX);
    policy.min_identity_proofing_level = Some(u32::MAX);
    let populated_json = concat!(
        r#"{"allowed_issuer_algorithms":["Ed25519","P256","Secp256k1"],"#,
        r#""allowed_holder_algorithms":["Ed25519","P256","Secp256k1"],"#,
        r#""allow_sd_jwt":true,"allow_zk":true,"allow_mdoc":false,"#,
        r#""required_claims":[{"claim_path":"date.of.birth","mode":"Gte","operand":{"Threshold":18}}],"#,
        r#""allowed_claimsets":[],"require_status":true,"max_status_age_seconds":18446744073709551615,"#,
        r#""require_qeaa":false,"min_qeaa_profile":"qualified","min_identity_proofing_level":4294967295}"#,
    );
    assert_eq!(serde_json::to_string(&policy)?, populated_json);
    assert_eq!(serde_json::from_str::<VpPolicy>(populated_json)?, policy);
    Ok(())
}

#[test]
fn all_operands_keep_the_original_externally_tagged_json() -> Result<(), serde_json::Error> {
    for (operand, expected) in [
        (PredicateOperand::None, r#""None""#),
        (
            PredicateOperand::Value(vec![0, 10, 255]),
            r#"{"Value":[0,10,255]}"#,
        ),
        (
            PredicateOperand::Threshold(u64::MAX),
            r#"{"Threshold":18446744073709551615}"#,
        ),
        (
            PredicateOperand::Range {
                min: 3,
                max: u64::MAX,
            },
            r#"{"Range":{"min":3,"max":18446744073709551615}}"#,
        ),
        (
            PredicateOperand::Set(vec![vec![1, 2], vec![], vec![255]]),
            r#"{"Set":[[1,2],[],[255]]}"#,
        ),
    ] {
        assert_eq!(serde_json::to_string(&operand)?, expected);
        assert_eq!(serde_json::from_str::<PredicateOperand>(expected)?, operand);
    }
    assert_eq!(
        serde_json::from_str::<PredicateOperand>(r#"{"None":null}"#)?,
        PredicateOperand::None
    );
    let claim = RequiredClaim {
        claim_path: "name".to_owned(),
        mode: DisclosureMode::Reveal,
        operand: PredicateOperand::None,
    };
    assert_eq!(
        serde_json::to_string(&claim)?,
        r#"{"claim_path":"name","mode":"Reveal","operand":"None"}"#
    );
    assert_eq!(
        serde_json::from_str::<RequiredClaim>(
            r#"{"claim_path":"name","mode":{"Reveal":null},"operand":"None"}"#,
        )?,
        claim
    );
    Ok(())
}

#[test]
fn policy_rejects_malformed_operands_and_uses_fixed_label_errors() -> Result<(), serde_json::Error>
{
    for input in [
        "null",
        r#"{}"#,
        r#"{"None":true}"#,
        r#"{"Value":[1,256]}"#,
        r#"{"Value":[1,-1]}"#,
        r#"{"Value":[3],"Threshold":5}"#,
        r#"{"Value":[3],"Value":[5]}"#,
        r#"{"Set":[[1,2],[255,256]]}"#,
        r#"{"Set":[[1,2],"untrusted-value"]}"#,
        r#"{"Range":{"min":1,"min":2,"max":9}}"#,
        r#"{"Threshold":"8"}"#,
    ] {
        assert!(
            serde_json::from_str::<PredicateOperand>(input).is_err(),
            "{input}"
        );
    }
    for input in [
        r#"{"claim_path":"name","mode":"Reveal"}"#,
        r#"{"claim_path":"name","mode":"Reveal","operand":null}"#,
        r#"{"claim_path":"name","mode":"untrusted-mode","operand":"None"}"#,
    ] {
        assert!(
            matches!(serde_json::from_str::<RequiredClaim>(input), Err(error) if !error.to_string().contains("untrusted-mode"))
        );
    }
    let policy_json = serde_json::to_string(&VpPolicy::default())?;
    let after_first_claim = policy_json.replace(
        r#""required_claims":[]"#,
        r#""required_claims":[{"claim_path":"first","mode":"Reveal","operand":"None"},{"claim_path":"second","mode":"Reveal","operand":{"Set":[[1],[256]]}}]"#,
    );
    assert!(serde_json::from_str::<VpPolicy>(&after_first_claim).is_err());
    Ok(())
}
