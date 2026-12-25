// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::indexing_slicing)]

use super::{
    trust_pb, AuthorizationPurpose, CertificatePosition, CertificateStatus,
    CertificateStatusEvidence, TrustAnchorEvidence, TrustAnchorKind, TrustDecision,
    TrustDecisionEvidence, TrustDecisionFailure, TrustDecisionOutcome, TrustPolicyId,
    TrustProtoError, TrustPurpose, TrustSourceEvidence,
};
use buffa::{EnumValue, Enumeration, Message};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MAX_FIXTURE_TRUST_DECISION_FAILURES: usize = super::MAX_TRUST_DECISION_FAILURES + 1;

#[test]
fn facade_decision_evidence_redacts_and_clears_linkable_identifiers() {
    fn assert_cleared_on_drop<T: ZeroizeOnDrop>() {}
    assert_cleared_on_drop::<TrustDecision>();
    assert_cleared_on_drop::<TrustDecisionEvidence>();

    let mut evidence = TrustDecisionEvidence {
        purpose: TrustPurpose::Generic,
        policy_id: TrustPolicyId::GenericX509V1,
        evaluated_at_unix: 0,
        source: Some(TrustSourceEvidence {
            source_id: [0xa5; 32],
            snapshot_id: [0xb6; 32],
        }),
        trust_anchor: None,
        certificate_status: Vec::new(),
        selected_path_certificate_sha256: vec![[0x5a; 32]],
    };

    let debug = format!("{evidence:?}");
    assert!(debug.contains("selected_path_certificate_count: 1"));
    assert!(!debug.contains("165, 165"));
    assert!(!debug.contains("90, 90"));
    let source_debug = format!("{:?}", evidence.source);
    assert!(source_debug.contains("<redacted>"));
    assert!(!source_debug.contains("165, 165"));
    evidence.zeroize();
    assert_eq!(
        evidence.source.map(|source| source.source_id),
        Some([0; 32])
    );
    assert_eq!(
        evidence.source.map(|source| source.snapshot_id),
        Some([0; 32])
    );
    assert!(evidence.selected_path_certificate_sha256.is_empty());
}

#[test]
fn facade_trust_decision_failure_round_trips_through_proto_enum() {
    use trust_pb::TrustDecisionFailure as Wire;
    use TrustDecisionFailure as Native;

    let cases = [
        (
            Native::NoValidPath,
            Wire::TRUST_DECISION_FAILURE_NO_VALID_PATH,
        ),
        (
            Native::ChainLinkPolicy,
            Wire::TRUST_DECISION_FAILURE_CHAIN_LINK_POLICY,
        ),
        (Native::Policy, Wire::TRUST_DECISION_FAILURE_POLICY),
        (Native::Status, Wire::TRUST_DECISION_FAILURE_STATUS),
        (Native::Signature, Wire::TRUST_DECISION_FAILURE_SIGNATURE),
        (
            Native::StatusRevoked,
            Wire::TRUST_DECISION_FAILURE_STATUS_REVOKED,
        ),
        (
            Native::StatusSuspended,
            Wire::TRUST_DECISION_FAILURE_STATUS_SUSPENDED,
        ),
        (
            Native::StatusUnknown,
            Wire::TRUST_DECISION_FAILURE_STATUS_UNKNOWN,
        ),
        (
            Native::StatusUnavailable,
            Wire::TRUST_DECISION_FAILURE_STATUS_UNAVAILABLE,
        ),
        (
            Native::StatusStale,
            Wire::TRUST_DECISION_FAILURE_STATUS_STALE,
        ),
        (
            Native::StatusNotYetValid,
            Wire::TRUST_DECISION_FAILURE_STATUS_NOT_YET_VALID,
        ),
        (
            Native::StatusMalformed,
            Wire::TRUST_DECISION_FAILURE_STATUS_MALFORMED,
        ),
        (
            Native::StatusInvalidSignature,
            Wire::TRUST_DECISION_FAILURE_STATUS_INVALID_SIGNATURE,
        ),
        (
            Native::StatusUnsupported,
            Wire::TRUST_DECISION_FAILURE_STATUS_UNSUPPORTED,
        ),
        (
            Native::SignatureIndeterminate,
            Wire::TRUST_DECISION_FAILURE_SIGNATURE_INDETERMINATE,
        ),
        (
            Native::InvalidEvaluationTime,
            Wire::TRUST_DECISION_FAILURE_INVALID_EVALUATION_TIME,
        ),
        (
            Native::PathSearchLimit,
            Wire::TRUST_DECISION_FAILURE_PATH_SEARCH_LIMIT,
        ),
    ];

    for (native, wire) in cases {
        assert_eq!(Wire::from(native), wire);
        assert_eq!(Native::try_from(EnumValue::from(wire)), Ok(native));
    }
}

#[test]
fn facade_authorization_purpose_round_trips_through_proto_enum() {
    let proto = trust_pb::AuthorizationPurpose::from(AuthorizationPurpose::QwacTlsServer);

    assert_eq!(
        AuthorizationPurpose::try_from(EnumValue::from(proto)),
        Ok(AuthorizationPurpose::QwacTlsServer)
    );
}

#[test]
fn facade_trust_proto_unknown_values_fail_closed() {
    assert_eq!(
        TrustDecisionFailure::try_from(EnumValue::<trust_pb::TrustDecisionFailure>::from(65_535)),
        Err(TrustProtoError::UnknownDecisionFailure)
    );
    assert_eq!(
        TrustDecisionFailure::try_from(EnumValue::from(
            trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_UNSPECIFIED
        )),
        Err(TrustProtoError::UnknownDecisionFailure)
    );
    assert_eq!(
        AuthorizationPurpose::try_from(EnumValue::<trust_pb::AuthorizationPurpose>::from(65_535)),
        Err(TrustProtoError::UnknownAuthorizationPurpose)
    );
}

#[test]
fn facade_trust_proto_error_maps_to_identity_core_reason() {
    let cases = [
        (
            TrustProtoError::UnknownDecisionFailure,
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_UNKNOWN_DECISION_FAILURE,
        ),
        (
            TrustProtoError::UnknownAuthorizationPurpose,
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_UNKNOWN_AUTHORIZATION_PURPOSE,
        ),
        (
            TrustProtoError::UnknownDecisionOutcome,
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_UNKNOWN_DECISION_OUTCOME,
        ),
        (
            TrustProtoError::UnknownTrustPurpose,
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_UNKNOWN_TRUST_PURPOSE,
        ),
        (
            TrustProtoError::UnknownTrustPolicy,
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_UNKNOWN_TRUST_POLICY,
        ),
        (
            TrustProtoError::UnknownTrustAnchorKind,
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_UNKNOWN_TRUST_ANCHOR_KIND,
        ),
        (
            TrustProtoError::UnknownCertificateStatus,
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_UNKNOWN_CERTIFICATE_STATUS,
        ),
        (
            TrustProtoError::UnknownCertificatePosition,
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_UNKNOWN_CERTIFICATE_POSITION,
        ),
        (
            TrustProtoError::InvalidDecisionEvidence,
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_INVALID_DECISION_EVIDENCE,
        ),
        (
            TrustProtoError::InconsistentDecisionOutcome,
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_INCONSISTENT_DECISION_OUTCOME,
        ),
        (
            TrustProtoError::InconsistentPurposePolicy,
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_INCONSISTENT_PURPOSE_POLICY,
        ),
        (
            TrustProtoError::ResourceLimit,
            IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_TRUST_PROTO_RESOURCE_LIMIT,
        ),
    ];

    for (error, expected) in cases {
        assert_eq!(IdentityCoreErrorReason::from(error), expected);
    }
}

#[test]
fn facade_trust_proto_rejects_unknown_enums_with_field_specific_errors() {
    let unknown_outcome = trust_pb::TrustDecision {
        outcome: EnumValue::from(65_535),
        ..Default::default()
    };
    assert_eq!(
        TrustDecision::try_from(unknown_outcome),
        Err(TrustProtoError::UnknownDecisionOutcome)
    );

    let unknown_purpose = trust_pb::TrustDecision {
        accepted: false,
        outcome: EnumValue::from(trust_pb::TrustDecisionOutcome::TRUST_DECISION_OUTCOME_REJECTED),
        failures: vec![EnumValue::from(
            trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_POLICY,
        )],
        evidence: buffa::MessageField::some(trust_pb::TrustDecisionEvidence {
            purpose: EnumValue::from(65_535),
            policy_id: EnumValue::from(trust_pb::TrustPolicyId::TRUST_POLICY_ID_GENERIC_X509_V1),
            ..Default::default()
        }),
        ..Default::default()
    };
    assert_eq!(
        TrustDecision::try_from(unknown_purpose),
        Err(TrustProtoError::UnknownTrustPurpose)
    );
}

#[test]
fn facade_trust_proto_rejects_mismatched_purpose_and_policy() {
    let proto = trust_pb::TrustDecision {
        accepted: false,
        outcome: EnumValue::from(trust_pb::TrustDecisionOutcome::TRUST_DECISION_OUTCOME_REJECTED),
        failures: vec![EnumValue::from(
            trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_POLICY,
        )],
        evidence: buffa::MessageField::some(trust_pb::TrustDecisionEvidence {
            purpose: EnumValue::from(trust_pb::TrustPurpose::TRUST_PURPOSE_QWAC_TLS_SERVER),
            policy_id: EnumValue::from(trust_pb::TrustPolicyId::TRUST_POLICY_ID_EU_QSEAL_V1),
            ..Default::default()
        }),
        ..Default::default()
    };

    assert_eq!(
        TrustDecision::try_from(proto),
        Err(TrustProtoError::InconsistentPurposePolicy)
    );
}

#[test]
fn facade_trust_decision_converts_to_and_from_proto() {
    let decision = TrustDecision {
        accepted: false,
        outcome: TrustDecisionOutcome::Rejected,
        failures: vec![
            TrustDecisionFailure::NoValidPath,
            TrustDecisionFailure::Signature,
        ],
        evidence: TrustDecisionEvidence {
            purpose: TrustPurpose::Generic,
            policy_id: TrustPolicyId::GenericX509V1,
            evaluated_at_unix: 1_700_000_000,
            source: None,
            trust_anchor: None,
            certificate_status: Vec::new(),
            selected_path_certificate_sha256: Vec::new(),
        },
    };

    let proto = trust_pb::TrustDecision::from(&decision);

    assert!(!proto.accepted);
    assert_eq!(
        proto.failures.first().map(|failure| failure.to_i32()),
        Some(trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_NO_VALID_PATH.to_i32())
    );

    let roundtrip = TrustDecision::try_from(proto);
    assert_eq!(roundtrip, Ok(decision));
}

#[test]
#[allow(clippy::unwrap_used)]
fn facade_trusted_anchor_kinds_preserve_distinct_path_shapes_through_protobuf() {
    let leaf_status = CertificateStatusEvidence {
        position: CertificatePosition::Leaf,
        status: CertificateStatus::Good,
    };
    let root_status = CertificateStatusEvidence {
        position: CertificatePosition::TrustAnchor,
        status: CertificateStatus::Exempt,
    };
    for (kind, other_kind, path, status) in [
        (
            TrustAnchorKind::DirectEndEntity,
            TrustAnchorKind::RootCertificate,
            vec![[1; 32]],
            vec![leaf_status],
        ),
        (
            TrustAnchorKind::RootCertificate,
            TrustAnchorKind::DirectEndEntity,
            vec![[1; 32], [2; 32]],
            vec![leaf_status, root_status],
        ),
    ] {
        let decision = TrustDecision {
            accepted: true,
            outcome: TrustDecisionOutcome::Trusted,
            failures: Vec::new(),
            evidence: TrustDecisionEvidence {
                purpose: TrustPurpose::Generic,
                policy_id: TrustPolicyId::GenericX509V1,
                evaluated_at_unix: 1_700_000_000,
                source: None,
                trust_anchor: Some(TrustAnchorEvidence {
                    kind,
                    configured_index: 1,
                }),
                certificate_status: status,
                selected_path_certificate_sha256: path,
            },
        };
        let encoded = Zeroizing::new(trust_pb::TrustDecision::from(&decision).encode_to_vec());
        let received = trust_pb::TrustDecision::decode(&mut encoded.as_slice()).unwrap();
        assert_eq!(TrustDecision::try_from(received.clone()), Ok(decision));

        let mut inconsistent = received;
        let anchor = inconsistent
            .evidence
            .as_option_mut()
            .and_then(|evidence| evidence.trust_anchor.as_option_mut())
            .unwrap();
        anchor.kind = trust_pb::TrustAnchorKind::from(other_kind).into();
        assert_eq!(
            TrustDecision::try_from(inconsistent),
            Err(TrustProtoError::InvalidDecisionEvidence)
        );
    }
}

#[test]
fn facade_rejects_unspecified_and_unregistered_anchor_kinds() {
    for invalid_kind in [0, 65_535] {
        let decision = trust_pb::TrustDecision {
            outcome: trust_pb::TrustDecisionOutcome::TRUST_DECISION_OUTCOME_REJECTED.into(),
            failures: vec![
                trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_NO_VALID_PATH.into(),
            ],
            evidence: buffa::MessageField::some(trust_pb::TrustDecisionEvidence {
                purpose: trust_pb::TrustPurpose::TRUST_PURPOSE_GENERIC.into(),
                policy_id: trust_pb::TrustPolicyId::TRUST_POLICY_ID_GENERIC_X509_V1.into(),
                trust_anchor: buffa::MessageField::some(trust_pb::TrustAnchorEvidence {
                    kind: EnumValue::from(invalid_kind),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            TrustDecision::try_from(decision),
            Err(TrustProtoError::UnknownTrustAnchorKind)
        );
    }
}

#[test]
fn facade_eudi_purpose_policy_pairs_round_trip_without_generic_fallback() {
    let pairs = [
        (
            TrustPurpose::PidIssuance,
            TrustPolicyId::EtsiTs1194126PidProviderV1,
        ),
        (TrustPurpose::PidStatus, TrustPolicyId::EudiPidStatusV1),
        (
            TrustPurpose::EudiWalletProviderAttestation,
            TrustPolicyId::EtsiTs1194126WalletProviderV1,
        ),
        (
            TrustPurpose::EudiWalletOrKeyStorageStatus,
            TrustPolicyId::EudiWalletOrKeyStorageStatusV1,
        ),
        (
            TrustPurpose::WalletRelyingPartyAccessCertificate,
            TrustPolicyId::EtsiTs1194118WrpacV1,
        ),
        (
            TrustPurpose::WalletRelyingPartyRegistrationCertificate,
            TrustPolicyId::EtsiTs119475WrprcV1,
        ),
        (
            TrustPurpose::WalletRelyingPartyRegistrationCertificateStatus,
            TrustPolicyId::EtsiTs119475WrprcStatusV1,
        ),
        (
            TrustPurpose::WalletRelyingPartyRegistrySigning,
            TrustPolicyId::EudiTs5RegistryResponseSigningV1,
        ),
    ];

    for (purpose, policy_id) in pairs {
        let decision = TrustDecision {
            accepted: false,
            outcome: TrustDecisionOutcome::Rejected,
            failures: vec![TrustDecisionFailure::Policy],
            evidence: TrustDecisionEvidence {
                purpose,
                policy_id,
                evaluated_at_unix: 1_700_000_000,
                source: None,
                trust_anchor: None,
                certificate_status: Vec::new(),
                selected_path_certificate_sha256: Vec::new(),
            },
        };
        let proto = trust_pb::TrustDecision::from(&decision);
        assert_eq!(TrustDecision::try_from(proto), Ok(decision));
    }
}

#[test]
fn facade_eudi_proto_rejects_cross_purpose_policy_reuse() {
    let proto = trust_pb::TrustDecision {
        accepted: false,
        outcome: EnumValue::from(trust_pb::TrustDecisionOutcome::TRUST_DECISION_OUTCOME_REJECTED),
        failures: vec![EnumValue::from(
            trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_POLICY,
        )],
        evidence: buffa::MessageField::some(trust_pb::TrustDecisionEvidence {
            purpose: EnumValue::from(trust_pb::TrustPurpose::TRUST_PURPOSE_PID_ISSUANCE),
            policy_id: EnumValue::from(
                trust_pb::TrustPolicyId::TRUST_POLICY_ID_ETSI_TS_119_412_6_WALLET_PROVIDER_V1,
            ),
            ..Default::default()
        }),
        ..Default::default()
    };

    assert_eq!(
        TrustDecision::try_from(proto),
        Err(TrustProtoError::InconsistentPurposePolicy)
    );
}

#[test]
fn facade_ts5_registry_signing_proto_rejects_cross_identity_aliases() {
    let invalid_pairs = [
        (
            trust_pb::TrustPurpose::TRUST_PURPOSE_WALLET_RELYING_PARTY_REGISTRY_SIGNING,
            trust_pb::TrustPolicyId::TRUST_POLICY_ID_GENERIC_X509_V1,
        ),
        (
            trust_pb::TrustPurpose::TRUST_PURPOSE_WALLET_RELYING_PARTY_REGISTRY_SIGNING,
            trust_pb::TrustPolicyId::TRUST_POLICY_ID_ETSI_JADES_BASELINE_B_V1,
        ),
        (
            trust_pb::TrustPurpose::TRUST_PURPOSE_WALLET_RELYING_PARTY_REGISTRY_SIGNING,
            trust_pb::TrustPolicyId::TRUST_POLICY_ID_ETSI_TS_119_475_WRPRC_V1,
        ),
        (
            trust_pb::TrustPurpose::TRUST_PURPOSE_GENERIC,
            trust_pb::TrustPolicyId::TRUST_POLICY_ID_EUDI_TS5_REGISTRY_RESPONSE_SIGNING_V1,
        ),
        (
            trust_pb::TrustPurpose::TRUST_PURPOSE_JADES_SIGNER,
            trust_pb::TrustPolicyId::TRUST_POLICY_ID_EUDI_TS5_REGISTRY_RESPONSE_SIGNING_V1,
        ),
        (
            trust_pb::TrustPurpose::TRUST_PURPOSE_WALLET_RELYING_PARTY_REGISTRATION_CERTIFICATE,
            trust_pb::TrustPolicyId::TRUST_POLICY_ID_EUDI_TS5_REGISTRY_RESPONSE_SIGNING_V1,
        ),
    ];

    for (purpose, policy_id) in invalid_pairs {
        let proto = trust_pb::TrustDecision {
            accepted: false,
            outcome: EnumValue::from(
                trust_pb::TrustDecisionOutcome::TRUST_DECISION_OUTCOME_REJECTED,
            ),
            failures: vec![EnumValue::from(
                trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_POLICY,
            )],
            evidence: buffa::MessageField::some(trust_pb::TrustDecisionEvidence {
                purpose: EnumValue::from(purpose),
                policy_id: EnumValue::from(policy_id),
                ..Default::default()
            }),
            ..Default::default()
        };

        assert_eq!(
            TrustDecision::try_from(proto),
            Err(TrustProtoError::InconsistentPurposePolicy)
        );
    }
}

#[test]
fn facade_trusted_proto_requires_consistent_anchor_path_and_status_evidence() {
    let proto = trust_pb::TrustDecision {
        accepted: true,
        outcome: EnumValue::from(trust_pb::TrustDecisionOutcome::TRUST_DECISION_OUTCOME_TRUSTED),
        evidence: buffa::MessageField::some(trust_pb::TrustDecisionEvidence {
            purpose: EnumValue::from(trust_pb::TrustPurpose::TRUST_PURPOSE_GENERIC),
            policy_id: EnumValue::from(trust_pb::TrustPolicyId::TRUST_POLICY_ID_GENERIC_X509_V1),
            ..Default::default()
        }),
        ..Default::default()
    };

    assert_eq!(
        TrustDecision::try_from(proto),
        Err(TrustProtoError::InvalidDecisionEvidence)
    );
}

#[test]
fn facade_trusted_proto_rejects_non_good_status_and_repeated_path_certificates(
) -> Result<(), TrustProtoError> {
    let trusted = || trust_pb::TrustDecision {
        accepted: true,
        outcome: EnumValue::from(trust_pb::TrustDecisionOutcome::TRUST_DECISION_OUTCOME_TRUSTED),
        evidence: buffa::MessageField::some(trust_pb::TrustDecisionEvidence {
            purpose: EnumValue::from(trust_pb::TrustPurpose::TRUST_PURPOSE_GENERIC),
            policy_id: EnumValue::from(trust_pb::TrustPolicyId::TRUST_POLICY_ID_GENERIC_X509_V1),
            trust_anchor: buffa::MessageField::some(trust_pb::TrustAnchorEvidence {
                kind: EnumValue::from(
                    trust_pb::TrustAnchorKind::TRUST_ANCHOR_KIND_ROOT_CERTIFICATE,
                ),
                ..Default::default()
            }),
            certificate_status: vec![
                trust_pb::CertificateStatusEvidence {
                    position: EnumValue::from(
                        trust_pb::CertificatePosition::CERTIFICATE_POSITION_LEAF,
                    ),
                    status: EnumValue::from(trust_pb::CertificateStatus::CERTIFICATE_STATUS_GOOD),
                    ..Default::default()
                },
                trust_pb::CertificateStatusEvidence {
                    position: EnumValue::from(
                        trust_pb::CertificatePosition::CERTIFICATE_POSITION_TRUST_ANCHOR,
                    ),
                    status: EnumValue::from(trust_pb::CertificateStatus::CERTIFICATE_STATUS_EXEMPT),
                    ..Default::default()
                },
            ],
            selected_path_certificate_sha256: vec![vec![1; 32], vec![2; 32]],
            ..Default::default()
        }),
        ..Default::default()
    };

    let mut revoked = trusted();
    {
        let evidence = revoked
            .evidence
            .as_option_mut()
            .ok_or(TrustProtoError::InvalidDecisionEvidence)?;
        evidence
            .certificate_status
            .first_mut()
            .ok_or(TrustProtoError::InvalidDecisionEvidence)?
            .status = EnumValue::from(trust_pb::CertificateStatus::CERTIFICATE_STATUS_REVOKED);
    }
    assert_eq!(
        TrustDecision::try_from(revoked),
        Err(TrustProtoError::InvalidDecisionEvidence)
    );

    let mut optional_status = trusted();
    {
        let evidence = optional_status
            .evidence
            .as_option_mut()
            .ok_or(TrustProtoError::InvalidDecisionEvidence)?;
        evidence
            .certificate_status
            .first_mut()
            .ok_or(TrustProtoError::InvalidDecisionEvidence)?
            .status = EnumValue::from(trust_pb::CertificateStatus::CERTIFICATE_STATUS_NOT_CHECKED);
    }
    let decoded = TrustDecision::try_from(optional_status.clone());
    assert!(decoded.is_ok());
    if let Ok(decision) = decoded {
        assert_eq!(
            TrustDecision::try_from(trust_pb::TrustDecision::from(&decision)),
            Ok(decision)
        );
    }

    let mut required_status = optional_status;
    {
        let evidence = required_status
            .evidence
            .as_option_mut()
            .ok_or(TrustProtoError::InvalidDecisionEvidence)?;
        evidence.purpose = EnumValue::from(trust_pb::TrustPurpose::TRUST_PURPOSE_QEAA_ISSUER);
        evidence.policy_id = EnumValue::from(trust_pb::TrustPolicyId::TRUST_POLICY_ID_EU_QEAA_V1);
    }
    assert_eq!(
        TrustDecision::try_from(required_status.clone()),
        Err(TrustProtoError::InvalidDecisionEvidence)
    );
    {
        let evidence = required_status
            .evidence
            .as_option_mut()
            .ok_or(TrustProtoError::InvalidDecisionEvidence)?;
        evidence
            .certificate_status
            .first_mut()
            .ok_or(TrustProtoError::InvalidDecisionEvidence)?
            .status = EnumValue::from(trust_pb::CertificateStatus::CERTIFICATE_STATUS_EXEMPT);
    }
    assert_eq!(
        TrustDecision::try_from(required_status),
        Err(TrustProtoError::InvalidDecisionEvidence)
    );

    let mut repeated_path = trusted();
    {
        let evidence = repeated_path
            .evidence
            .as_option_mut()
            .ok_or(TrustProtoError::InvalidDecisionEvidence)?;
        *evidence
            .selected_path_certificate_sha256
            .get_mut(1)
            .ok_or(TrustProtoError::InvalidDecisionEvidence)? = vec![1; 32];
    }
    assert_eq!(
        TrustDecision::try_from(repeated_path),
        Err(TrustProtoError::InvalidDecisionEvidence)
    );
    Ok(())
}

#[test]
#[allow(clippy::unwrap_used)]
fn facade_trust_proto_repeated_fields_are_bounded_before_projection() {
    use super::MAX_TRUST_DECISION_PATH_CERTIFICATES;

    let failure = trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_NO_VALID_PATH;
    let proto = trust_pb::TrustDecision {
        accepted: false,
        outcome: EnumValue::from(trust_pb::TrustDecisionOutcome::TRUST_DECISION_OUTCOME_REJECTED),
        failures: vec![failure.into()],
        evidence: buffa::MessageField::some(trust_pb::TrustDecisionEvidence {
            purpose: EnumValue::from(trust_pb::TrustPurpose::TRUST_PURPOSE_GENERIC),
            policy_id: EnumValue::from(trust_pb::TrustPolicyId::TRUST_POLICY_ID_GENERIC_X509_V1),
            ..Default::default()
        }),
        ..Default::default()
    };

    let mut too_many_failures = proto.clone();
    too_many_failures.failures = vec![failure.into(); MAX_FIXTURE_TRUST_DECISION_FAILURES];

    const MAX_FIXTURE_PATH_ITEMS: usize =
        MAX_TRUST_DECISION_PATH_CERTIFICATES.checked_add(1).unwrap();
    let mut too_many_certificates = proto.clone();
    too_many_certificates
        .evidence
        .as_option_mut()
        .unwrap()
        .selected_path_certificate_sha256 = vec![vec![0]; MAX_FIXTURE_PATH_ITEMS];
    let mut too_many_statuses = proto;
    too_many_statuses
        .evidence
        .as_option_mut()
        .unwrap()
        .certificate_status =
        vec![trust_pb::CertificateStatusEvidence::default(); MAX_FIXTURE_PATH_ITEMS];

    for invalid in [too_many_failures, too_many_certificates, too_many_statuses] {
        assert_eq!(
            TrustDecision::try_from(invalid),
            Err(TrustProtoError::ResourceLimit)
        );
    }
}

#[test]
fn facade_rejects_duplicate_failures_and_mismatched_outcome_flags() {
    let failure = trust_pb::TrustDecisionFailure::TRUST_DECISION_FAILURE_POLICY;
    let proto = trust_pb::TrustDecision {
        outcome: trust_pb::TrustDecisionOutcome::TRUST_DECISION_OUTCOME_REJECTED.into(),
        failures: vec![failure.into()],
        evidence: buffa::MessageField::some(trust_pb::TrustDecisionEvidence {
            purpose: trust_pb::TrustPurpose::TRUST_PURPOSE_GENERIC.into(),
            policy_id: trust_pb::TrustPolicyId::TRUST_POLICY_ID_GENERIC_X509_V1.into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    assert!(TrustDecision::try_from(proto.clone()).is_ok());

    let mut duplicate = proto.clone();
    duplicate.failures.push(failure.into());
    assert_eq!(
        TrustDecision::try_from(duplicate),
        Err(TrustProtoError::InvalidDecisionEvidence)
    );

    let mut contradicted = proto;
    contradicted.accepted = true;
    assert_eq!(
        TrustDecision::try_from(contradicted),
        Err(TrustProtoError::InconsistentDecisionOutcome)
    );
}

#[test]
fn facade_adapter_construction_uses_the_same_receipt_admission() {
    let evidence = || TrustDecisionEvidence {
        purpose: TrustPurpose::Generic,
        policy_id: TrustPolicyId::GenericX509V1,
        evaluated_at_unix: 1_800_000_000,
        source: None,
        trust_anchor: None,
        certificate_status: Vec::new(),
        selected_path_certificate_sha256: Vec::new(),
    };
    let decision = TrustDecision::from_parts(
        TrustDecisionOutcome::Rejected,
        vec![TrustDecisionFailure::NoValidPath],
        evidence(),
    )
    .unwrap();
    assert!(!decision.is_accepted());
    assert_eq!(
        TrustDecision::try_from(trust_pb::TrustDecision::from(&decision)).unwrap(),
        decision
    );
    assert_eq!(
        TrustDecision::from_parts(TrustDecisionOutcome::Trusted, Vec::new(), evidence()),
        Err(TrustProtoError::InvalidDecisionEvidence)
    );
    assert_eq!(
        TrustDecision::from_parts(
            TrustDecisionOutcome::Rejected,
            vec![TrustDecisionFailure::NoValidPath; MAX_FIXTURE_TRUST_DECISION_FAILURES],
            evidence()
        ),
        Err(TrustProtoError::ResourceLimit)
    );
    let mut oversized = evidence();
    oversized.selected_path_certificate_sha256 = vec![
        [0; 32];
        super::MAX_TRUST_DECISION_PATH_CERTIFICATES
            .checked_add(1)
            .unwrap()
    ];
    assert_eq!(
        TrustDecision::from_parts(
            TrustDecisionOutcome::Rejected,
            vec![TrustDecisionFailure::NoValidPath],
            oversized
        ),
        Err(TrustProtoError::ResourceLimit)
    );
}

#[test]
fn qualified_electronic_signature_purpose_preserves_distinct_wire_identity() {
    let authorization = trust_pb::AuthorizationPurpose::from(AuthorizationPurpose::QesSigner);
    assert_eq!(
        authorization,
        trust_pb::AuthorizationPurpose::AUTHORIZATION_PURPOSE_QES_SIGNER
    );
    assert_eq!(
        AuthorizationPurpose::try_from(EnumValue::from(authorization)),
        Ok(AuthorizationPurpose::QesSigner)
    );
}
