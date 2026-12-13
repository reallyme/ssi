// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Observed decision provenance at the generated result boundary.

#![allow(clippy::expect_used)]

use buffa::Message;
use reallyme_credential_audit::{
    decode_decision_verification_provenance as decode,
    validate_decision_verification_provenance as validate,
    validate_observed_verification_binding as bind, DecisionVerificationProvenanceError as Error,
    VerificationProvenanceError, MAX_DECISION_VERIFICATION_PROVENANCE_BYTES,
};
use reallyme_ssi_proto::generated::proto::identity::audit::v1::{
    decision_verification_provenance::Record, verification_provenance_observation::Observation,
    DecisionVerificationProvenance, ObservedVerificationBinding,
    ObservedVerificationOutcome as Outcome, ObservedVerificationProfile as Profile,
    ObservedVerificationProvenance, VerificationProvenance, VerificationProvenanceAspect as Aspect,
    VerificationProvenanceInapplicable, VerificationProvenanceNotRun,
    VerificationProvenanceObservation, VerificationProvenanceUnavailable,
};
use zeroize::Zeroizing;

const CREDENTIAL: Profile = Profile::SdJwtVcPinnedIssuerV1;
const PRESENTATION: Profile = Profile::Openid4vpSdJwtVcPinnedIssuerV1;
const PRESENTATION_WITH_STATUS: Profile = Profile::Openid4vpSdJwtVcPinnedIssuerWithStatusV1;

fn operation(profile: Profile, outcome: Outcome) -> ObservedVerificationBinding {
    ObservedVerificationBinding::default()
        .with_profile(profile)
        .with_outcome(outcome)
        .with_policy_id("verifier-policy")
        .with_policy_revision_sha256(vec![1; 32])
        .with_valid_at_unix(1_800_000_000)
        .with_evaluated_at_unix(1_800_000_001)
        .with_authenticated_evidence_sha256(vec![2; 32])
        .with_decision_sha256(vec![3; 32])
        .with_trace_id(vec![4; 16])
}

fn report(binding: &ObservedVerificationBinding) -> DecisionVerificationProvenance {
    DecisionVerificationProvenance::default().with_record(observed_report(binding).into())
}

fn observed_report(binding: &ObservedVerificationBinding) -> ObservedVerificationProvenance {
    let status = binding.profile == CREDENTIAL || binding.profile == PRESENTATION_WITH_STATUS;
    let presentation = binding.profile != CREDENTIAL;
    let observations = [
        (Aspect::DidMe, None),
        (Aspect::DidWeb, None),
        (Aspect::DidEbsi, None),
        (Aspect::W3cDidCore, None),
        (Aspect::Openid4vp, presentation.then_some("1.0")),
        (Aspect::Openid4vci, None),
        (Aspect::SdJwtVc, Some("draft-ietf-oauth-sd-jwt-vc-22")),
        (Aspect::Iso180135, None),
        (Aspect::EudiWalletArf, None),
        (Aspect::SdJwt, Some("RFC 9901")),
        (
            Aspect::TokenStatusList,
            status.then_some("draft-ietf-oauth-status-list-21"),
        ),
        (Aspect::TrustSnapshot, None),
        (Aspect::StatusSnapshot, None),
        (Aspect::SchemaSnapshot, None),
        (Aspect::DidResolver, None),
        (Aspect::TrustResolver, None),
        (Aspect::StatusResolver, None),
        (Aspect::StatusPublication, None),
    ]
    .into_iter()
    .map(|(aspect, version)| {
        let state = if aspect == Aspect::StatusPublication && status {
            Observation::AppliedSha256(vec![5; 32].into())
        } else if let Some(version) = version {
            Observation::AppliedIdentifier(version.into())
        } else {
            VerificationProvenanceInapplicable::default().into()
        };
        VerificationProvenanceObservation::default()
            .with_aspect(aspect)
            .with_observation(state)
    })
    .collect::<Vec<_>>();
    ObservedVerificationProvenance::default()
        .with_binding(binding.clone())
        .with_observations(observations)
}

fn observed(value: &mut DecisionVerificationProvenance) -> &mut ObservedVerificationProvenance {
    value
        .record
        .as_mut()
        .and_then(|record| match record {
            Record::Observed(value) => Some(value.as_mut()),
            Record::Complete(_) => None,
        })
        .expect("fixture has the observed variant")
}

fn observation(
    value: &mut DecisionVerificationProvenance,
    aspect: Aspect,
) -> &mut VerificationProvenanceObservation {
    observed(value)
        .observations
        .iter_mut()
        .find(|item| item.aspect == aspect)
        .expect("supported fixture aspect")
}

#[test]
fn supported_profiles_round_trip_and_correlate_to_their_producer() {
    for profile in [CREDENTIAL, PRESENTATION, PRESENTATION_WITH_STATUS] {
        let binding = operation(profile, Outcome::Allow);
        let value = report(&binding);
        let encoded = Zeroizing::new(value.encode_to_vec());
        let decoded = decode(&encoded).expect("decode generated provenance envelope");
        assert_eq!(decoded, value);
        assert_eq!(validate(&decoded), Ok(()));
        assert_eq!(bind(&decoded, &observed_report(&binding)), Ok(()));
    }
}

#[test]
fn correlation_rejects_cross_decision_policy_and_profile_swaps() {
    let binding = operation(CREDENTIAL, Outcome::Allow);
    let envelope = report(&binding);
    for different in [
        binding.clone().with_profile(PRESENTATION_WITH_STATUS),
        binding.clone().with_outcome(Outcome::Deny),
        binding.clone().with_policy_id("other-policy"),
        binding.clone().with_policy_revision_sha256(vec![6; 32]),
        binding.clone().with_valid_at_unix(1_799_999_999),
        binding.clone().with_evaluated_at_unix(1_800_000_002),
        binding
            .clone()
            .with_authenticated_evidence_sha256(vec![7; 32]),
        binding.clone().with_decision_sha256(vec![8; 32]),
        binding.with_trace_id(vec![9; 16]),
    ] {
        assert_eq!(
            bind(&envelope, &observed_report(&different)),
            Err(Error::BindingMismatch)
        );
    }

    let required_status = operation(PRESENTATION_WITH_STATUS, Outcome::Allow);
    let skipped_status = report(&required_status.clone().with_profile(PRESENTATION));
    assert_eq!(validate(&skipped_status), Ok(()));
    assert_eq!(
        bind(&skipped_status, &observed_report(&required_status)),
        Err(Error::BindingMismatch)
    );
}

#[test]
fn correlation_rejects_observation_substitution_with_the_same_binding() {
    let binding = operation(PRESENTATION_WITH_STATUS, Outcome::Allow);
    let expected = observed_report(&binding);
    for (aspect, value) in [
        (
            Aspect::StatusPublication,
            Observation::AppliedSha256(vec![8; 32].into()),
        ),
        (
            Aspect::SdJwtVc,
            Observation::AppliedIdentifier("previous-version".into()),
        ),
    ] {
        let mut substituted = report(&binding);
        observation(&mut substituted, aspect).observation = Some(value);
        assert_eq!(validate(&substituted), Ok(()));
        assert_eq!(
            bind(&substituted, &expected),
            Err(Error::ObservationsMismatch)
        );
    }
}

#[test]
fn exact_wire_admission_rejects_competing_variants_and_duplicate_fields() {
    let binding = operation(CREDENTIAL, Outcome::Allow);
    let complete = DecisionVerificationProvenance::default()
        .with_record(VerificationProvenance::default().into());
    let complete_bytes = Zeroizing::new(complete.encode_to_vec());
    let observed_bytes = Zeroizing::new(report(&binding).encode_to_vec());
    for (first, second) in [
        (complete_bytes.as_slice(), observed_bytes.as_slice()),
        (observed_bytes.as_slice(), complete_bytes.as_slice()),
        (observed_bytes.as_slice(), observed_bytes.as_slice()),
    ] {
        let bytes = Zeroizing::new([first, second].concat());
        assert_eq!(decode(&bytes), Err(Error::NonCanonicalEncoding));
    }
    assert_eq!(decode(&[0x1a, 0]), Err(Error::NonCanonicalEncoding));
    assert_eq!(decode(&[0x12, 1]), Err(Error::InvalidEncoding));
    let over_limit = MAX_DECISION_VERIFICATION_PROVENANCE_BYTES
        .checked_add(1)
        .expect("test wire limit");
    assert_eq!(decode(&vec![0; over_limit]), Err(Error::WireLimit));
}

#[test]
fn observed_provenance_requires_explicit_known_profile_outcome_and_inventory() {
    assert_eq!(
        validate(&DecisionVerificationProvenance::default()),
        Err(Error::MissingRecord)
    );
    let future_record = DecisionVerificationProvenance::decode(&mut [0x1a, 0].as_slice())
        .expect("unknown variant decodes as absence");
    assert_eq!(validate(&future_record), Err(Error::MissingRecord));

    let binding = operation(CREDENTIAL, Outcome::Allow);
    let mut unknown_profile = report(&binding);
    observed(&mut unknown_profile).binding = binding.clone().with_profile(99_i32).into();
    assert_eq!(validate(&unknown_profile), Err(Error::UnsupportedProfile));
    let mut unknown_outcome = report(&binding);
    observed(&mut unknown_outcome).binding = binding.clone().with_outcome(99_i32).into();
    assert_eq!(validate(&unknown_outcome), Err(Error::UnsupportedOutcome));

    let mut no_binding = report(&binding);
    observed(&mut no_binding).binding = Default::default();
    assert_eq!(validate(&no_binding), Err(Error::MissingBinding));
    let mut absent = report(&binding);
    observed(&mut absent).observations.clear();
    assert_eq!(validate(&absent), Err(Error::InvalidInventory));
    let mut duplicate = report(&binding);
    observation(&mut duplicate, Aspect::TrustResolver).aspect = Aspect::DidResolver.into();
    assert_eq!(validate(&duplicate), Err(Error::InvalidInventory));
}

#[test]
fn missing_applicable_evidence_cannot_be_reported_as_inapplicable_or_allow() {
    let binding = operation(CREDENTIAL, Outcome::Allow);
    for state in [
        None,
        Some(VerificationProvenanceInapplicable::default().into()),
        Some(VerificationProvenanceNotRun::default().into()),
        Some(Observation::Unavailable(
            VerificationProvenanceUnavailable::EvidenceMissing.into(),
        )),
        Some(Observation::AppliedSha256(vec![0; 32].into())),
        Some(Observation::AppliedSha256(vec![1; 31].into())),
    ] {
        let mut envelope = report(&binding);
        observation(&mut envelope, Aspect::StatusPublication).observation = state;
        assert_eq!(
            validate(&envelope),
            Err(Error::InvalidObservation(Aspect::StatusPublication))
        );
    }

    let mut envelope = report(&operation(PRESENTATION, Outcome::Allow));
    observation(&mut envelope, Aspect::StatusPublication).observation =
        Some(Observation::AppliedSha256(vec![10; 32].into()));
    assert_eq!(
        validate(&envelope),
        Err(Error::InvalidObservation(Aspect::StatusPublication))
    );

    let mut envelope = report(&binding);
    observation(&mut envelope, Aspect::SdJwtVc).observation =
        Some(Observation::AppliedIdentifier("1.0\nwrong".into()));
    assert_eq!(
        validate(&envelope),
        Err(Error::InvalidObservation(Aspect::SdJwtVc))
    );
}

#[test]
fn failure_can_distinguish_unavailable_evidence_from_a_check_not_run() {
    let binding = operation(PRESENTATION_WITH_STATUS, Outcome::Indeterminate);
    let mut value = report(&binding);
    observation(&mut value, Aspect::StatusPublication).observation = Some(
        Observation::Unavailable(VerificationProvenanceUnavailable::SourceUnavailable.into()),
    );
    observation(&mut value, Aspect::TokenStatusList).observation =
        Some(VerificationProvenanceNotRun::default().into());
    let expected = observed(&mut value).clone();
    assert_eq!(bind(&value, &expected), Ok(()));
    observation(&mut value, Aspect::StatusPublication).observation =
        Some(Observation::Unavailable(99_i32.into()));
    assert_eq!(
        validate(&value),
        Err(Error::InvalidObservation(Aspect::StatusPublication))
    );
}

#[test]
fn observed_binding_rejects_reversed_times_and_bad_identifiers() {
    let binding = operation(CREDENTIAL, Outcome::Allow);
    let reversed = report(&binding.clone().with_evaluated_at_unix(1_799_999_999));
    assert_eq!(
        validate(&reversed),
        Err(Error::Field(VerificationProvenanceError::InvalidTimeOrder))
    );
    for bad in [
        binding.clone().with_policy_revision_sha256(vec![0; 32]),
        binding
            .clone()
            .with_authenticated_evidence_sha256(vec![1; 33]),
        binding.clone().with_decision_sha256(Vec::new()),
        binding.with_trace_id(vec![1; 17]),
    ] {
        assert_eq!(
            validate(&report(&bad)),
            Err(Error::InvalidBindingIdentifier)
        );
    }
}
