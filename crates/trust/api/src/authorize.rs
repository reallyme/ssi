// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
use envelopes_x509::{X509Certificate, X509Chain, TSL_KEY_IDENTIFIER_BYTES};
use time::OffsetDateTime;

use crate::{AuthorizationPurpose, TrustApiError, TrustedListPolicyErrorReason};
use identity_trust_tsl_core::{
    AdditionalServiceInformation, ServiceDigitalIdentity, ServiceQualification, TrustService,
    TrustServiceHistoryEntry, TrustServiceStatus, TrustServiceType, TrustedList, TslError,
    TslTimestamp,
};
use reallyme_trust_core::{
    CertificatePosition as CoreCertificatePosition, CertificateStatus as CoreCertificateStatus,
    TrustDecision, TrustOutcome, TrustPolicyId as CoreTrustPolicyId,
    TrustPurpose as CoreTrustPurpose,
};

mod qualified;
mod service;

use service::{is_selected, ServiceMatch};

pub use service::{
    authorize_issuer_for_service, TrustedListServiceAuthorization, TrustedListServiceId,
    TrustedListServiceProtoError,
};

#[cfg(all(
    feature = "native",
    not(any(
        target_os = "android",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_arch = "wasm32"
    ))
))]
pub(crate) mod qualified_timestamp;

mod sealed {
    /// Restricts [`super::AuthenticatedTrustedList`] to backend receipts.
    pub trait Sealed {}
}

/// A trusted list whose XMLDSig signature and signer trust were verified by a
/// supported backend.
///
/// The trait is sealed: only authenticated verification receipts (such as the
/// native `VerifiedTrustedList`) implement it. Unauthenticated parser output
/// therefore cannot be used to authorize an issuer. Builds without a trusted
/// list verification backend have no implementor, so TSL authorization fails
/// closed at compile time rather than accepting unverified lists.
pub trait AuthenticatedTrustedList: sealed::Sealed {
    /// Borrows the authenticated normalized trusted list.
    fn authenticated_list(&self) -> &TrustedList;

    /// Returns the SHA-256 identity of the authenticated source document
    /// when the verifier retained that binding.
    fn authenticated_document_sha256(&self) -> Option<[u8; 32]> {
        None
    }
}

#[cfg(all(
    feature = "native",
    not(any(
        target_os = "android",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos"
    ))
))]
mod native_receipt {
    use super::{sealed, AuthenticatedTrustedList, TrustedList};

    impl sealed::Sealed for crate::tsl::VerifiedTrustedList {}

    impl AuthenticatedTrustedList for crate::tsl::VerifiedTrustedList {
        fn authenticated_list(&self) -> &TrustedList {
            self.list()
        }

        fn authenticated_document_sha256(&self) -> Option<[u8; 32]> {
            Some(self.document_sha256())
        }
    }
}

/// Authorize a trusted certificate chain against an authenticated Trusted
/// List (TSL).
///
/// Preconditions:
/// - `decision.accepted == true`
/// - `decision.chain` is present and ordered leaf → root
///
/// This function:
/// - requires the list to be fresh at the decision's trusted evaluation time
///   (`ListIssueDateTime <= evaluated_at < NextUpdate`)
/// - selects each service state effective at that time from the complete,
///   unprojected service history
/// - finds the QTSP service key in the verified chain (for CA/QC services,
///   only issuing certificates above the leaf are considered)
/// - checks service status and validity
/// - applies service-wide and certificate-filtered authorization to the leaf
pub fn authorize_issuer<L>(
    decision: &TrustDecision,
    tsl: &L,
    purpose: AuthorizationPurpose,
) -> Result<(), TrustApiError>
where
    L: AuthenticatedTrustedList + ?Sized,
{
    authorize_issuer_in_list(
        decision,
        tsl.authenticated_list(),
        purpose,
        CreationDeviceRequirement::None,
        None,
    )
    .map(|_| ())
}

/// Authorize a trusted signature or seal certificate and its qualified
/// creation device under the effective trusted-list service and qualifiers.
pub fn authorize_signing_with_qscd(
    decision: &TrustDecision,
    list: &dyn AuthenticatedTrustedList,
    purpose: AuthorizationPurpose,
) -> Result<(), TrustApiError> {
    if !matches!(
        purpose,
        AuthorizationPurpose::QesSigner | AuthorizationPurpose::QsealSigner
    ) {
        return Err(TrustApiError::NotAuthorized);
    }
    authorize_issuer_in_list(
        decision,
        list.authenticated_list(),
        purpose,
        CreationDeviceRequirement::Required,
        None,
    )
    .map(|_| ())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CreationDeviceRequirement {
    None,
    Required,
}

fn authorize_issuer_in_list<'decision, 'list>(
    decision: &'decision TrustDecision,
    tsl: &'list TrustedList,
    purpose: AuthorizationPurpose,
    device: CreationDeviceRequirement,
    selected: Option<&'list TrustService>,
) -> Result<ServiceMatch<'decision, 'list>, TrustApiError> {
    if !decision.is_accepted() || decision.outcome() != TrustOutcome::Trusted {
        return Err(TrustApiError::NotTrusted);
    }
    if decision.evidence().certificate_status.iter().any(|status| {
        !matches!(status.position, CoreCertificatePosition::TrustAnchor)
            && status.status != CoreCertificateStatus::Good
    }) {
        return Err(TrustApiError::NotAuthorized);
    }
    if !decision_scope_matches(decision, purpose) {
        return Err(TrustApiError::NotAuthorized);
    }

    let chain = decision.chain().ok_or(TrustApiError::NotTrusted)?;
    authorize_validated_chain_in_list(
        chain,
        decision.evidence().evaluated_at,
        tsl,
        purpose,
        device,
        selected,
    )
}

/// Match the immutable receipt to the authorization purpose and its policy;
/// this prevents replaying a baseline decision across qualified profiles.
fn decision_scope_matches(decision: &TrustDecision, purpose: AuthorizationPurpose) -> bool {
    let expected = match purpose {
        AuthorizationPurpose::QeaaIssuer => {
            (CoreTrustPurpose::QeaaIssuer, CoreTrustPolicyId::EuQeaaV1)
        }
        AuthorizationPurpose::QwacTlsServer => {
            (CoreTrustPurpose::QwacTlsServer, CoreTrustPolicyId::EuQwacV1)
        }
        AuthorizationPurpose::QsealSigner => {
            (CoreTrustPurpose::QsealSigner, CoreTrustPolicyId::EuQsealV1)
        }
        AuthorizationPurpose::QesSigner => {
            (CoreTrustPurpose::QesSigner, CoreTrustPolicyId::EuQesV1)
        }
        _ => return false,
    };
    decision.evidence().purpose == expected.0 && decision.evidence().policy_id == expected.1
}

/// Applies trusted-list service authorization to a chain that has already
/// passed the sealed trust-decision gate above. Keeping this projection
/// separate lets the policy logic be tested without making trust receipts
/// constructible by callers.
fn authorize_validated_chain_in_list<'chain, 'list>(
    chain: &'chain X509Chain,
    evaluated_at: OffsetDateTime,
    tsl: &'list TrustedList,
    purpose: AuthorizationPurpose,
    device: CreationDeviceRequirement,
    selected: Option<&'list TrustService>,
) -> Result<ServiceMatch<'chain, 'list>, TrustApiError> {
    let leaf = chain.certs.first().ok_or(TrustApiError::NotTrusted)?;

    verify_trusted_list_freshness_at(tsl, evaluated_at)?;

    if let Some(qualified_purpose) = qualified_certificate_purpose(purpose) {
        return qualified::authorize_qualified_certificate(
            chain,
            leaf,
            evaluated_at,
            tsl,
            qualified_purpose,
            device,
            selected,
        );
    }

    let mut matched_service = false;
    let mut active_service = false;
    let mut unknown_status = false;
    let mut known_type_mismatch = false;
    let mut unknown_type = false;

    for service in tsl
        .services()
        .filter(|service| is_selected(service, selected))
    {
        let Some(state) = effective_service_state(service, evaluated_at) else {
            continue;
        };
        // A CA/QC service authorizes certificates it issued. Its key must
        // therefore appear above the leaf; a leaf that merely reuses the
        // service key does not make the service its issuer.
        let first_candidate = usize::from(state.requires_issuing_certificate());
        let Some(certificate) = chain
            .certs
            .iter()
            .skip(first_candidate)
            .find(|certificate| state.matches_certificate(certificate))
        else {
            continue;
        };
        matched_service = true;
        match verify_service_status(state) {
            Ok(()) => active_service = true,
            Err(TrustApiError::ServiceStatusUnknown) => {
                unknown_status = true;
                continue;
            }
            Err(TrustApiError::ServiceNotActive) => continue,
            Err(error) => return Err(error),
        }
        match verify_service_purpose(state, purpose) {
            Ok(()) => return Ok(ServiceMatch { certificate, state }),
            Err(TrustApiError::ServiceTypeUnknown) => unknown_type = true,
            Err(TrustApiError::ServiceTypeMismatch) => known_type_mismatch = true,
            Err(error) => return Err(error),
        }
    }

    if !matched_service {
        Err(TrustApiError::NotAuthorized)
    } else if known_type_mismatch {
        Err(TrustApiError::ServiceTypeMismatch)
    } else if unknown_type && active_service {
        Err(TrustApiError::ServiceTypeUnknown)
    } else if unknown_status {
        Err(TrustApiError::ServiceStatusUnknown)
    } else {
        Err(TrustApiError::ServiceNotActive)
    }
}

fn verify_trusted_list_freshness_at(
    tsl: &TrustedList,
    evaluated_at: OffsetDateTime,
) -> Result<(), TrustApiError> {
    // The list was authenticated at its own verification time. Authorization
    // may run later or for an earlier trusted time, so freshness is re-checked
    // against the decision's evaluation time before any service is selected.
    identity_trust_tsl_core::validate_tsl_freshness(tsl, evaluated_at).map_err(
        |error| match error {
            TslError::Expired => {
                TrustApiError::TrustedListPolicy(TrustedListPolicyErrorReason::Expired)
            }
            other => TrustApiError::TrustedList(other),
        },
    )
}

/// Validate that the service was active at the decision's trusted evaluation time.
fn verify_service_status(service: EffectiveServiceState<'_>) -> Result<(), TrustApiError> {
    match service.status() {
        TrustServiceStatus::Granted => Ok(()),
        TrustServiceStatus::Indeterminate | TrustServiceStatus::Other(_) => {
            Err(TrustApiError::ServiceStatusUnknown)
        }
        _ => Err(TrustApiError::ServiceNotActive),
    }
}

/// Validate that the service authorizes the requested purpose.
fn verify_service_purpose(
    service: EffectiveServiceState<'_>,
    purpose: AuthorizationPurpose,
) -> Result<(), TrustApiError> {
    let allowed = match (purpose, service.service_type()) {
        (AuthorizationPurpose::QeaaIssuer, TrustServiceType::QualifiedElectronicAttestation) => {
            true
        }
        (AuthorizationPurpose::QwacTlsServer, TrustServiceType::CaQualifiedCertificates)
        | (AuthorizationPurpose::QsealSigner, TrustServiceType::CaQualifiedCertificates)
        | (AuthorizationPurpose::QesSigner, TrustServiceType::CaQualifiedCertificates) => false,
        (_, TrustServiceType::Other(_)) => return Err(TrustApiError::ServiceTypeUnknown),
        _ => false,
    };

    if allowed {
        Ok(())
    } else {
        Err(TrustApiError::ServiceTypeMismatch)
    }
}

#[derive(Clone, Copy)]
pub(super) enum QualifiedCertificatePurpose {
    Website,
    ElectronicSeal,
    ElectronicSignature,
}

fn qualified_certificate_purpose(
    purpose: AuthorizationPurpose,
) -> Option<QualifiedCertificatePurpose> {
    match purpose {
        AuthorizationPurpose::QwacTlsServer => Some(QualifiedCertificatePurpose::Website),
        AuthorizationPurpose::QsealSigner => Some(QualifiedCertificatePurpose::ElectronicSeal),
        AuthorizationPurpose::QesSigner => Some(QualifiedCertificatePurpose::ElectronicSignature),
        AuthorizationPurpose::QeaaIssuer => None,
        _ => None,
    }
}

#[derive(Clone, Copy)]
pub(super) enum EffectiveServiceState<'a> {
    Current(&'a TrustService),
    Historical(&'a TrustServiceHistoryEntry),
}

impl<'a> EffectiveServiceState<'a> {
    fn service_type(self) -> &'a TrustServiceType {
        match self {
            Self::Current(service) => &service.service_type,
            Self::Historical(service) => &service.service_type,
        }
    }

    fn status(self) -> &'a TrustServiceStatus {
        match self {
            Self::Current(service) => &service.status,
            Self::Historical(service) => &service.status,
        }
    }

    fn status_starting_time(self) -> TslTimestamp {
        match self {
            Self::Current(service) => service.status_starting_time,
            Self::Historical(service) => service.status_starting_time,
        }
    }

    fn qualifications(self) -> &'a [ServiceQualification] {
        match self {
            Self::Current(service) => &service.qualifications,
            Self::Historical(service) => &service.qualifications,
        }
    }

    fn additional_service_information(self) -> &'a [AdditionalServiceInformation] {
        match self {
            Self::Current(service) => &service.additional_service_information,
            Self::Historical(service) => &service.additional_service_information,
        }
    }

    fn requires_issuing_certificate(self) -> bool {
        matches!(
            self.service_type(),
            TrustServiceType::CaQualifiedCertificates
        )
    }

    fn matches_certificate(self, certificate: &X509Certificate) -> bool {
        match self {
            // TS 119 612 clause 5.5.3 identifies one service public key and
            // permits multiple certificate representations for that key.
            // Match the authenticated key, not one certificate encoding. The
            // canonical SubjectPublicKeyInfo was extracted and checked when
            // the list was parsed, so no certificate is re-parsed here.
            Self::Current(service) => match &service.digital_identity {
                ServiceDigitalIdentity::Pki(identity) => identity
                    .subject_public_key_info_der()
                    .is_some_and(|service_key| service_key == certificate.spki_der.as_slice()),
                ServiceDigitalIdentity::NonPki(_) => false,
            },
            // TS 119 612 v2.4.1 clause 5.6.3 intentionally removes
            // certificates from service history and retains X509SKI as the
            // machine-processable historical key identifier. The identifier
            // is compared with values computed from the candidate's
            // SubjectPublicKeyInfo, never with the candidate's self-asserted
            // SubjectKeyIdentifier extension. A history row without a usable
            // identifier is a non-authorizing barrier.
            Self::Historical(service) => service
                .digital_identity
                .as_ref()
                .and_then(ServiceDigitalIdentity::subject_key_identifier)
                .is_some_and(|historical| {
                    historical.len() == TSL_KEY_IDENTIFIER_BYTES
                        && certificate.matches_key_identifier(historical)
                }),
        }
    }
}

fn effective_service_state(
    service: &TrustService,
    evaluated_at: time::OffsetDateTime,
) -> Option<EffectiveServiceState<'_>> {
    // A parser-isolated anomaly makes this service key unusable for every
    // decision time. Falling back to an older row would turn malformed or
    // conflicting authenticated data into authorization and make the result
    // depend on XML document order.
    if matches!(service.status, TrustServiceStatus::Indeterminate) {
        return Some(EffectiveServiceState::Current(service));
    }
    // TS 119 612 service history is a sequence of effective-dated states. Selecting the
    // newest state first prevents an older certificate or status from remaining authorized
    // after a later rotation, withdrawal, or service-type change.
    select_effective_state(
        service_states(service),
        (evaluated_at.unix_timestamp(), evaluated_at.nanosecond()),
        |state| timestamp_key(state.status_starting_time()),
    )
}

fn service_states(service: &TrustService) -> impl Iterator<Item = EffectiveServiceState<'_>> {
    core::iter::once(EffectiveServiceState::Current(service)).chain(
        service
            .history
            .iter()
            .map(EffectiveServiceState::Historical),
    )
}

fn timestamp_key(timestamp: TslTimestamp) -> (i64, u32) {
    (timestamp.unix_seconds(), timestamp.nanosecond())
}

fn select_effective_state<State: Copy>(
    states: impl IntoIterator<Item = State>,
    evaluated_at: (i64, u32),
    starting_at: impl Fn(State) -> (i64, u32),
) -> Option<State> {
    let mut selected = None;
    for state in states {
        let start = starting_at(state);
        if start <= evaluated_at && selected.is_none_or(|existing| start > starting_at(existing)) {
            selected = Some(state);
        }
    }
    selected
}

#[cfg(kani)]
#[path = "authorize_proof_tests.rs"]
mod proof_tests;

#[cfg(test)]
#[path = "authorize_tests.rs"]
mod tests;
