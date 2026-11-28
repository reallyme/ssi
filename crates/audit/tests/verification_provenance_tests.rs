// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verification provenance boundary and memory-hygiene coverage.

#![allow(clippy::unwrap_used)]

use reallyme_credential_audit::{
    validate_verification_provenance, StandardsVersions, VerificationProvenance,
    VerificationProvenanceError, VerificationProvenanceField, VerificationResolvers,
    MAX_PROVENANCE_TEXT_BYTES,
};

fn provenance() -> VerificationProvenance {
    VerificationProvenance {
        evaluated_at_unix: 1_800_000_000,
        valid_at_unix: 1_799_999_900,
        policy_id: String::from("wallet-verification"),
        policy_version: String::from("2026-09"),
        standards_versions: StandardsVersions {
            did_me: String::from("1.0"),
            did_web: String::from("community-draft"),
            did_ebsi: String::from("v2"),
            w3c_did_core: String::from("1.0"),
            openid4vp: String::from("1.0"),
            openid4vci: String::from("1.0"),
            sd_jwt_vc: String::from("draft-22"),
            iso_18013_5: String::from("2021"),
            eudi_wallet_arf: String::from("2.3.0"),
        },
        trust_snapshot_id: String::from("trust-17"),
        status_snapshot_id: String::from("status-41"),
        schema_snapshot_id: String::from("schema-9"),
        resolvers: VerificationResolvers {
            did_resolver: String::from("did-resolver-3"),
            trust_resolver: String::from("trust-resolver-2"),
            status_resolver: String::from("status-resolver-5"),
        },
        evidence_digest: String::from("sha256:0123456789abcdef"),
        trace_id: String::from("trace-24"),
    }
}

#[test]
fn did_web_standard_version_is_required_at_the_provenance_boundary() {
    validate_verification_provenance(&provenance()).unwrap();

    let mut missing = provenance();
    missing.standards_versions.did_web.clear();
    assert_eq!(
        validate_verification_provenance(&missing),
        Err(VerificationProvenanceError::Missing(
            VerificationProvenanceField::DidWebVersion,
        ))
    );
}

#[test]
fn did_web_standard_version_rejects_oversized_untrusted_input() {
    let mut oversized = provenance();
    oversized.standards_versions.did_web = "x".repeat(MAX_PROVENANCE_TEXT_BYTES + 1);
    assert_eq!(
        validate_verification_provenance(&oversized),
        Err(VerificationProvenanceError::TooLarge(
            VerificationProvenanceField::DidWebVersion,
        ))
    );
}

#[test]
fn did_ebsi_standard_version_is_required_at_the_provenance_boundary() {
    validate_verification_provenance(&provenance()).unwrap();

    let mut missing = provenance();
    missing.standards_versions.did_ebsi.clear();
    assert_eq!(
        validate_verification_provenance(&missing),
        Err(VerificationProvenanceError::Missing(
            VerificationProvenanceField::DidEbsiVersion,
        ))
    );
}

#[test]
fn did_ebsi_standard_version_rejects_oversized_untrusted_input() {
    let mut oversized = provenance();
    oversized.standards_versions.did_ebsi = "x".repeat(MAX_PROVENANCE_TEXT_BYTES + 1);
    assert_eq!(
        validate_verification_provenance(&oversized),
        Err(VerificationProvenanceError::TooLarge(
            VerificationProvenanceField::DidEbsiVersion,
        ))
    );
}

#[test]
fn provenance_debug_output_is_redacted_and_owned_values_zeroize() {
    use zeroize::Zeroize;

    let mut value = provenance();
    assert_eq!(format!("{value:?}"), "VerificationProvenance(<redacted>)");
    value.zeroize();
    assert!(value.standards_versions.did_web.is_empty());
}

#[test]
fn provenance_text_rejects_control_and_bidi_characters() {
    let mut newline = provenance();
    newline.standards_versions.did_web = "1.0\ninjected".to_owned();
    assert_eq!(
        validate_verification_provenance(&newline),
        Err(VerificationProvenanceError::InvalidCharacters(
            VerificationProvenanceField::DidWebVersion,
        ))
    );

    let mut bidi = provenance();
    bidi.trace_id = "trace-\u{2066}24".to_owned();
    assert_eq!(
        validate_verification_provenance(&bidi),
        Err(VerificationProvenanceError::InvalidCharacters(
            VerificationProvenanceField::TraceId,
        ))
    );
}

#[test]
fn provenance_proto_round_trip_preserves_every_field() {
    use reallyme_ssi_proto::generated::proto::identity::audit::v1 as pb;
    let original = provenance();
    let wire = pb::VerificationProvenance::try_from(&original).unwrap();
    assert_eq!(VerificationProvenance::try_from(wire).unwrap(), original);
}

#[test]
fn provenance_proto_rejects_missing_nested_records_and_invalid_fields() {
    use reallyme_ssi_proto::generated::proto::identity::audit::v1 as pb;
    let original = provenance();
    let mut wire = pb::VerificationProvenance::try_from(&original).unwrap();
    wire.standards_versions = Default::default();
    assert_eq!(
        VerificationProvenance::try_from(wire),
        Err(VerificationProvenanceError::Missing(
            VerificationProvenanceField::StandardsVersions
        ))
    );
    let mut wire = pb::VerificationProvenance::try_from(&original).unwrap();
    wire.resolvers = Default::default();
    assert_eq!(
        VerificationProvenance::try_from(wire),
        Err(VerificationProvenanceError::Missing(
            VerificationProvenanceField::Resolvers
        ))
    );
    let mut wire = pb::VerificationProvenance::try_from(&original).unwrap();
    wire.trace_id = "x"
        .repeat(MAX_PROVENANCE_TEXT_BYTES.checked_add(1).unwrap())
        .into();
    assert_eq!(
        VerificationProvenance::try_from(wire),
        Err(VerificationProvenanceError::TooLarge(
            VerificationProvenanceField::TraceId
        ))
    );
    let mut wire = pb::VerificationProvenance::try_from(&original).unwrap();
    wire.policy_id = "unsafe\u{202e}identifier".into();
    assert_eq!(
        VerificationProvenance::try_from(wire),
        Err(VerificationProvenanceError::InvalidCharacters(
            VerificationProvenanceField::PolicyId
        ))
    );
    let mut invalid = provenance();
    invalid.valid_at_unix = invalid.evaluated_at_unix.checked_add(1).unwrap();
    assert_eq!(
        pb::VerificationProvenance::try_from(&invalid).err(),
        Some(VerificationProvenanceError::InvalidTimeOrder)
    );
}

#[test]
fn generated_provenance_redacts_and_clears_text() {
    use reallyme_ssi_proto::generated::proto::identity::audit::v1 as pb;
    use zeroize::{Zeroize, ZeroizeOnDrop};
    fn assert_drop_guard<T: ZeroizeOnDrop>() {}
    assert_drop_guard::<pb::VerificationProvenance>();
    assert_drop_guard::<pb::StandardsVersions>();
    assert_drop_guard::<pb::VerificationResolvers>();
    let value = provenance();
    let mut wire = pb::VerificationProvenance::try_from(&value).unwrap();
    let debug = format!("{wire:?}");
    assert!(!debug.contains(&value.policy_id));
    assert!(!debug.contains(&value.trace_id));
    wire.zeroize();
    assert!(wire.policy_id.is_empty());
    assert!(wire.trace_id.is_empty());
}
