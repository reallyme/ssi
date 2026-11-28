// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protobuf failure-mapping vectors shared with independent language consumers.

use buffa::{Enumeration, Message};
use envelopes_x509::{
    projections::{ProjectionError, ProjectionErrorReason},
    GeneralNameSyntaxErrorReason,
};
use identity_core_primitives::validate_json::JsonBoundaryError;
use reallyme_credential::CredentialIssueProviderError;
use reallyme_credential_audit::{VerificationProvenanceError, VerificationProvenanceField};
use reallyme_credential_status::{TokenStatusListError, TokenStatusListInvalidReason};
use reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use reallyme_ssi_proto_codec::forwarding::ProtobufForwardingError;
use reallyme_trust::TrustApiError;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    domain: String,
    reason_enum: String,
    reason: String,
    reason_code: u32,
    wire_hex: String,
}

#[test]
#[allow(clippy::expect_used, clippy::panic)]
fn public_errors_match_the_language_neutral_contract() {
    let vectors: Vectors =
        serde_json::from_str(include_str!("../../../vectors/failure-mapping.json"))
            .expect("valid failure vectors");
    let actual: Vec<(&str, IdentityStackError)> = vec![
        (
            "token_invalid.unsupported_profile",
            TokenStatusListInvalidReason::UnsupportedProfile.into(),
        ),
        (
            "token_invalid.invalid_uri",
            TokenStatusListInvalidReason::InvalidUri.into(),
        ),
        (
            "token_invalid.invalid_bits",
            TokenStatusListInvalidReason::InvalidBits.into(),
        ),
        (
            "token_invalid.status_value_out_of_range",
            TokenStatusListInvalidReason::StatusValueOutOfRange.into(),
        ),
        (
            "token_invalid.unsupported_status_value",
            TokenStatusListInvalidReason::UnsupportedStatusValue.into(),
        ),
        (
            "token_invalid.invalid_length",
            TokenStatusListInvalidReason::InvalidLength.into(),
        ),
        (
            "token_invalid.invalid_index",
            TokenStatusListInvalidReason::InvalidIndex.into(),
        ),
        (
            "token_invalid.invalid_time_claims",
            TokenStatusListInvalidReason::InvalidTimeClaims.into(),
        ),
        (
            "token_invalid.invalid_compressed_list",
            TokenStatusListInvalidReason::InvalidCompressedList.into(),
        ),
        (
            "token_invalid.invalid_cwt_claims",
            TokenStatusListInvalidReason::InvalidCwtClaims.into(),
        ),
        (
            "token_invalid.invalid_identifier",
            TokenStatusListInvalidReason::InvalidIdentifier.into(),
        ),
        ("token.encoding", TokenStatusListError::Encoding.into()),
        (
            "token.authentication",
            TokenStatusListError::Authentication.into(),
        ),
        ("token.expired", TokenStatusListError::Expired.into()),
        ("token.stale", TokenStatusListError::Stale.into()),
        (
            "token.retrieval_unavailable",
            TokenStatusListError::RetrievalUnavailable.into(),
        ),
        (
            "token.not_yet_valid",
            TokenStatusListError::NotYetValid.into(),
        ),
        (
            "token.subject_mismatch",
            TokenStatusListError::SubjectMismatch.into(),
        ),
        (
            "token.invalid_certificate_chain",
            TokenStatusListError::InvalidCertificateChain.into(),
        ),
        (
            "token.certificate_path_rejected",
            TokenStatusListError::CertificatePathRejected.into(),
        ),
        (
            "token.invalid_certificate_key",
            TokenStatusListError::InvalidCertificateKey.into(),
        ),
        (
            "trust.invalid_certificate",
            TrustApiError::InvalidCertificate.into(),
        ),
        ("trust.input_limit", TrustApiError::InputLimit.into()),
        (
            "trust.unsupported_decision",
            TrustApiError::UnsupportedDecision.into(),
        ),
        (
            "forward.resource_limit",
            ProtobufForwardingError::ResourceLimit.into(),
        ),
        (
            "forward.invalid_wire",
            ProtobufForwardingError::InvalidWire.into(),
        ),
        (
            "forward.allocation",
            ProtobufForwardingError::Allocation.into(),
        ),
        (
            "provider.capability_unsupported",
            CredentialIssueProviderError::CapabilityUnsupported.into(),
        ),
        (
            "provider.policy_violation",
            CredentialIssueProviderError::PolicyViolation.into(),
        ),
        (
            "provider.provider_failure",
            CredentialIssueProviderError::ProviderFailure.into(),
        ),
        (
            "provider.revision_conflict",
            CredentialIssueProviderError::RevisionConflict.into(),
        ),
        (
            "provenance.missing",
            VerificationProvenanceError::Missing(VerificationProvenanceField::PolicyId).into(),
        ),
        (
            "provenance.too_large",
            VerificationProvenanceError::TooLarge(VerificationProvenanceField::PolicyId).into(),
        ),
        (
            "provenance.invalid_characters",
            VerificationProvenanceError::InvalidCharacters(VerificationProvenanceField::PolicyId)
                .into(),
        ),
        (
            "provenance.invalid_time_order",
            VerificationProvenanceError::InvalidTimeOrder.into(),
        ),
        (
            "json_boundary.invalid_document",
            JsonBoundaryError::invalid_document().into(),
        ),
        (
            "projection.invalid_der",
            ProjectionError {
                reason: ProjectionErrorReason::InvalidDer,
            }
            .into(),
        ),
        (
            "projection.invalid_string_encoding",
            ProjectionError {
                reason: ProjectionErrorReason::InvalidStringEncoding,
            }
            .into(),
        ),
        (
            "projection.duplicate_extension",
            ProjectionError {
                reason: ProjectionErrorReason::DuplicateExtension,
            }
            .into(),
        ),
        (
            "projection.certificate_too_large",
            ProjectionError {
                reason: ProjectionErrorReason::CertificateTooLarge,
            }
            .into(),
        ),
        (
            "projection.too_many_extensions",
            ProjectionError {
                reason: ProjectionErrorReason::TooManyExtensions,
            }
            .into(),
        ),
        (
            "projection.too_many_name_attributes",
            ProjectionError {
                reason: ProjectionErrorReason::TooManyNameAttributes,
            }
            .into(),
        ),
        (
            "projection.too_many_general_names",
            ProjectionError {
                reason: ProjectionErrorReason::TooManyGeneralNames,
            }
            .into(),
        ),
        (
            "projection.too_many_distribution_points",
            ProjectionError {
                reason: ProjectionErrorReason::TooManyDistributionPoints,
            }
            .into(),
        ),
        (
            "projection.too_many_access_descriptions",
            ProjectionError {
                reason: ProjectionErrorReason::TooManyAccessDescriptions,
            }
            .into(),
        ),
        (
            "projection.der_complexity_limit",
            ProjectionError {
                reason: ProjectionErrorReason::DerComplexityLimit,
            }
            .into(),
        ),
        (
            "general.input_too_large",
            IdentityCoreErrorReason::from(GeneralNameSyntaxErrorReason::InputTooLarge).into(),
        ),
        (
            "general.invalid_uri",
            IdentityCoreErrorReason::from(GeneralNameSyntaxErrorReason::InvalidUri).into(),
        ),
        (
            "general.invalid_mailbox",
            IdentityCoreErrorReason::from(GeneralNameSyntaxErrorReason::InvalidMailbox).into(),
        ),
        (
            "general.unsupported_address_literal",
            IdentityCoreErrorReason::from(GeneralNameSyntaxErrorReason::UnsupportedAddressLiteral)
                .into(),
        ),
        (
            "general.invalid_uri_authority",
            IdentityCoreErrorReason::from(GeneralNameSyntaxErrorReason::InvalidUriAuthority).into(),
        ),
    ];
    assert_eq!(
        actual.len(),
        vectors
            .cases
            .iter()
            .filter(|case| case.domain == "IDENTITY_STACK_ERROR_DOMAIN_IDENTITY_CORE")
            .count(),
        "every public error family must be exercised"
    );
    for (id, error) in actual {
        let expected = vectors
            .cases
            .iter()
            .find(|case| case.id == id)
            .expect("case is present");
        assert_eq!(
            error.domain.as_known().expect("known domain").proto_name(),
            expected.domain,
            "{id}"
        );
        assert_eq!(error.reason_code, expected.reason_code, "{id}");
        assert_eq!(
            expected.reason_enum,
            "reallyme.identity_core.v1.IdentityCoreErrorReason"
        );
        let reason = IdentityCoreErrorReason::from_i32(
            i32::try_from(error.reason_code).expect("reason fits i32"),
        )
        .expect("known reason");
        assert_eq!(reason.proto_name(), expected.reason, "{id}");
        let encoded = error.try_encode_to_vec().expect("encode stack envelope");
        let hex: String = encoded.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(hex, expected.wire_hex, "{id}");
        assert!(error.correlation_id.is_empty());
    }
}
