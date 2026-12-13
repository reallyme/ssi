// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::Message;
use reallyme_ssi_proto::generated::proto::identity::audit::v1::{
    decision_verification_provenance::Record, verification_provenance_observation::Observation,
    DecisionVerificationProvenance, ObservedVerificationBinding,
    ObservedVerificationOutcome as Outcome, ObservedVerificationProfile as Profile,
    ObservedVerificationProvenance, VerificationProvenanceAspect as Aspect,
    VerificationProvenanceUnavailable as Unavailable,
};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::convert_provenance::validated_complete_records;
use crate::provenance::{validate_text, validate_time};
use crate::screen_text::contains_unsafe_text_chars;
use crate::{
    VerificationProvenanceError, VerificationProvenanceField, MAX_PROVENANCE_TEXT_BYTES,
    SHA256_DIGEST_LEN,
};

const TRACE_ID_BYTES: usize = 16;
/// Maximum encoded size of a complete or observed provenance envelope.
pub const MAX_DECISION_VERIFICATION_PROVENANCE_BYTES: usize = 64 * 1024;
const INVENTORY: [Aspect; 18] = [
    Aspect::DidMe,
    Aspect::DidWeb,
    Aspect::DidEbsi,
    Aspect::W3cDidCore,
    Aspect::Openid4vp,
    Aspect::Openid4vci,
    Aspect::SdJwtVc,
    Aspect::Iso180135,
    Aspect::EudiWalletArf,
    Aspect::SdJwt,
    Aspect::TokenStatusList,
    Aspect::TrustSnapshot,
    Aspect::StatusSnapshot,
    Aspect::SchemaSnapshot,
    Aspect::DidResolver,
    Aspect::TrustResolver,
    Aspect::StatusResolver,
    Aspect::StatusPublication,
];

/// Admission and correlation errors for complete or observed provenance.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum DecisionVerificationProvenanceError {
    /// The encoded envelope exceeds the wire budget.
    #[error("verification provenance exceeds its wire budget")]
    WireLimit,
    /// The encoded envelope is malformed protobuf.
    #[error("invalid verification provenance protobuf")]
    InvalidEncoding,
    /// The wire bytes have a competing variant or another non-canonical encoding.
    #[error("non-canonical verification provenance protobuf")]
    NonCanonicalEncoding,
    /// The envelope has no supported record.
    #[error("missing verification provenance record")]
    MissingRecord,
    /// The operation requires an observed record for correlation.
    #[error("observed verification provenance is required")]
    ObservedRecordRequired,
    /// An existing audit field failed its established validator.
    #[error(transparent)]
    Field(#[from] VerificationProvenanceError),
    /// A required decision binding was omitted.
    #[error("missing observed verification binding")]
    MissingBinding,
    /// No applicability rules are available for the supplied profile.
    #[error("unsupported observed verification profile")]
    UnsupportedProfile,
    /// The outcome was unspecified or unrecognized.
    #[error("unsupported observed verification outcome")]
    UnsupportedOutcome,
    /// A digest or trace identifier is absent, all zero, or has the wrong length.
    #[error("invalid observed verification digest or trace identifier")]
    InvalidBindingIdentifier,
    /// The aspect inventory is missing, duplicated, unknown, or out of order.
    #[error("invalid observed verification provenance inventory")]
    InvalidInventory,
    /// The observation does not satisfy the selected profile and outcome.
    #[error("invalid verification provenance observation")]
    InvalidObservation(Aspect),
    /// The report does not describe the independently established decision.
    #[error("verification provenance does not match the expected decision")]
    BindingMismatch,
    /// An observation differs from independently established evidence of execution.
    #[error("verification provenance does not match the expected observations")]
    ObservationsMismatch,
}

use DecisionVerificationProvenanceError as Error;

/// Decode an exact protobuf envelope with the canonical generated encoding.
///
/// The caller authenticates these bytes as part of the enclosing result. Checking
/// the original bytes prevents competing oneof arms or duplicate fields from
/// disappearing during protobuf decoding before the authenticity check.
pub fn decode_decision_verification_provenance(
    bytes: &[u8],
) -> Result<DecisionVerificationProvenance, Error> {
    if bytes.len() > MAX_DECISION_VERIFICATION_PROVENANCE_BYTES {
        return Err(Error::WireLimit);
    }
    let mut input = bytes;
    let provenance =
        DecisionVerificationProvenance::decode(&mut input).map_err(|_| Error::InvalidEncoding)?;
    let encoded = Zeroizing::new(provenance.encode_to_vec());
    if encoded.as_slice() != bytes {
        return Err(Error::NonCanonicalEncoding);
    }
    validate_decision_verification_provenance(&provenance)?;
    Ok(provenance)
}

/// Screen the generated result envelope and its selected record.
///
/// This checks structure and applicability. Authority is established by the
/// verified origin of the result and its correlation to the operation.
pub fn validate_decision_verification_provenance(
    provenance: &DecisionVerificationProvenance,
) -> Result<(), Error> {
    match provenance.record.as_ref().ok_or(Error::MissingRecord)? {
        Record::Complete(complete) => {
            validated_complete_records(complete)?;
        }
        Record::Observed(observed) => {
            validate_observed(observed)?;
        }
    }
    Ok(())
}

/// Validate and correlate observed provenance to the verifier's decision and observations.
///
/// The trusted verifier or authenticated execution context establishes the expected
/// binding and observation values independently of the result's provenance field.
/// Authenticate the entire transported result and check its original canonical bytes
/// before using a decoded provenance value.
pub fn validate_observed_verification_binding(
    provenance: &DecisionVerificationProvenance,
    expected: &ObservedVerificationProvenance,
) -> Result<(), Error> {
    let Some(Record::Observed(observed)) = provenance.record.as_ref() else {
        return Err(Error::ObservedRecordRequired);
    };
    if Some(validate_observed(observed)?) != expected.binding.as_option() {
        return Err(Error::BindingMismatch);
    }
    if observed.observations != expected.observations {
        return Err(Error::ObservationsMismatch);
    }
    Ok(())
}

fn validate_observed(
    observed: &ObservedVerificationProvenance,
) -> Result<&ObservedVerificationBinding, Error> {
    let binding = observed.binding.as_option().ok_or(Error::MissingBinding)?;
    let profile = match binding.profile.as_known() {
        Some(
            profile @ (Profile::SdJwtVcPinnedIssuerV1
            | Profile::Openid4vpSdJwtVcPinnedIssuerV1
            | Profile::Openid4vpSdJwtVcPinnedIssuerWithStatusV1),
        ) => profile,
        _ => return Err(Error::UnsupportedProfile),
    };
    let allowed = match binding.outcome.as_known() {
        Some(Outcome::Allow) => true,
        Some(Outcome::Deny | Outcome::Indeterminate | Outcome::Review) => false,
        _ => return Err(Error::UnsupportedOutcome),
    };
    validate_time(binding.valid_at_unix, VerificationProvenanceField::ValidAt)?;
    validate_time(
        binding.evaluated_at_unix,
        VerificationProvenanceField::EvaluatedAt,
    )?;
    if binding.valid_at_unix > binding.evaluated_at_unix {
        return Err(VerificationProvenanceError::InvalidTimeOrder.into());
    }
    validate_text(
        binding.policy_id.as_ref(),
        VerificationProvenanceField::PolicyId,
    )?;
    if !has_identifier(binding.trace_id.as_slice(), TRACE_ID_BYTES)
        || [
            &binding.policy_revision_sha256,
            &binding.authenticated_evidence_sha256,
            &binding.decision_sha256,
        ]
        .into_iter()
        .any(|digest| !has_identifier(digest.as_slice(), SHA256_DIGEST_LEN))
    {
        return Err(Error::InvalidBindingIdentifier);
    }

    if observed.observations.len() != INVENTORY.len() {
        return Err(Error::InvalidInventory);
    }
    for (observation, aspect) in observed.observations.iter().zip(INVENTORY) {
        if observation.aspect.as_known() != Some(aspect) {
            return Err(Error::InvalidInventory);
        }
        validate_observation(profile, allowed, aspect, observation.observation.as_ref())?;
    }
    Ok(binding)
}

#[derive(Clone, Copy)]
enum Requirement {
    Inapplicable,
    Identifier,
    Digest,
}

fn requirement(profile: Profile, aspect: Aspect) -> Requirement {
    let uses_status = matches!(
        profile,
        Profile::SdJwtVcPinnedIssuerV1 | Profile::Openid4vpSdJwtVcPinnedIssuerWithStatusV1
    );
    match aspect {
        Aspect::SdJwtVc | Aspect::SdJwt => Requirement::Identifier,
        Aspect::Openid4vp if profile != Profile::SdJwtVcPinnedIssuerV1 => Requirement::Identifier,
        Aspect::TokenStatusList if uses_status => Requirement::Identifier,
        Aspect::StatusPublication if uses_status => Requirement::Digest,
        // Local pins are covered by the policy revision. These profiles do
        // not load an external trust or schema snapshot or invoke a resolver.
        _ => Requirement::Inapplicable,
    }
}

fn validate_observation(
    profile: Profile,
    allowed: bool,
    aspect: Aspect,
    observation: Option<&Observation>,
) -> Result<(), Error> {
    match (requirement(profile, aspect), observation) {
        (Requirement::Inapplicable, Some(Observation::Inapplicable(_))) => Ok(()),
        (Requirement::Inapplicable, _) => Err(Error::InvalidObservation(aspect)),
        (Requirement::Identifier, Some(Observation::AppliedIdentifier(value)))
            if !value.trim().is_empty()
                && value.len() <= MAX_PROVENANCE_TEXT_BYTES
                && !contains_unsafe_text_chars(value.as_ref()) =>
        {
            Ok(())
        }
        (Requirement::Digest, Some(Observation::AppliedSha256(digest)))
            if has_identifier(digest.as_slice(), SHA256_DIGEST_LEN) =>
        {
            Ok(())
        }
        (_, Some(Observation::NotRun(_))) if !allowed => Ok(()),
        (Requirement::Identifier, Some(Observation::Unavailable(reason)))
            if !allowed && reason.as_known() == Some(Unavailable::RevisionUnknown) =>
        {
            Ok(())
        }
        (Requirement::Digest, Some(Observation::Unavailable(reason)))
            if !allowed
                && matches!(
                    reason.as_known(),
                    Some(Unavailable::EvidenceMissing | Unavailable::SourceUnavailable)
                ) =>
        {
            Ok(())
        }
        _ => Err(Error::InvalidObservation(aspect)),
    }
}

fn has_identifier(value: &[u8], size: usize) -> bool {
    value.len() == size && value.iter().any(|byte| *byte != 0)
}
