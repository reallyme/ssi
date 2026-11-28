// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{MdocIssuerAuthenticationPolicy, MdocIssuerAuthenticationSuite};
use crate::{MdocEnvelopeError, MdocValidationProfile};
use reallyme_cose::api::contract::{
    CoseContainerPolicy, CoseContainerProfile, CoseContainerPurpose, CoseEnvelopePolicy,
};
use reallyme_cose::containers::{ContainerPolicy, SignatureSuite};
use reallyme_cose::iso18013::{Iso18013SignatureAlgorithm, Iso18013SignatureCurve};
use reallyme_cose::CoseSignatureAlgorithm;

const MAX_ISSUER_SUITES: usize = 3;

pub(super) fn checked_suites(
    policy: &MdocIssuerAuthenticationPolicy,
) -> Result<Vec<SignatureSuite>, MdocEnvelopeError> {
    if policy.allowed_suites.is_empty() || policy.allowed_suites.len() > MAX_ISSUER_SUITES {
        return Err(MdocEnvelopeError::UnsupportedOperation);
    }
    let mut checked = Vec::new();
    checked
        .try_reserve_exact(policy.allowed_suites.len())
        .map_err(|_| MdocEnvelopeError::UnsupportedOperation)?;
    for suite in &policy.allowed_suites {
        let suite = cose_suite(
            suite
                .as_known()
                .ok_or(MdocEnvelopeError::UnsupportedOperation)?,
        )?;
        if checked.contains(&suite) {
            return Err(MdocEnvelopeError::UnsupportedOperation);
        }
        checked.push(suite);
    }
    Ok(checked)
}

pub(super) fn cose_suite(
    suite: MdocIssuerAuthenticationSuite,
) -> Result<SignatureSuite, MdocEnvelopeError> {
    let (algorithm, curve) = match suite {
        MdocIssuerAuthenticationSuite::Es256P256 => (
            Iso18013SignatureAlgorithm::Es256,
            Iso18013SignatureCurve::P256,
        ),
        MdocIssuerAuthenticationSuite::Es384P384 => (
            Iso18013SignatureAlgorithm::Es384,
            Iso18013SignatureCurve::P384,
        ),
        MdocIssuerAuthenticationSuite::Es512P521 => (
            Iso18013SignatureAlgorithm::Es512,
            Iso18013SignatureCurve::P521,
        ),
        _ => return Err(MdocEnvelopeError::UnsupportedOperation),
    };
    SignatureSuite::iso(algorithm, curve).map_err(|error| {
        MdocEnvelopeError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
            error.reason(),
            (MdocEnvelopeError::UnsupportedOperation).into(),
        ))
    })
}

pub(super) fn suite_from_registration(identifier: i64) -> Option<MdocIssuerAuthenticationSuite> {
    match CoseSignatureAlgorithm::from_identifier(identifier).ok()? {
        CoseSignatureAlgorithm::Es256 => Some(MdocIssuerAuthenticationSuite::Es256P256),
        CoseSignatureAlgorithm::Es384 => Some(MdocIssuerAuthenticationSuite::Es384P384),
        CoseSignatureAlgorithm::Es512 => Some(MdocIssuerAuthenticationSuite::Es512P521),
        _ => None,
    }
}

pub(super) fn container_policy(
    profile: MdocValidationProfile,
) -> Result<ContainerPolicy, MdocEnvelopeError> {
    let profile = match profile {
        MdocValidationProfile::Iso18013_5_2021 => CoseContainerProfile::Iso2021,
        MdocValidationProfile::Edition2Draft => CoseContainerProfile::IsoEdition2Dis,
    };
    let policy = CoseContainerPolicy::default()
        .with_profile(profile)
        .with_purpose(CoseContainerPurpose::IssuerMso)
        .with_envelope(CoseEnvelopePolicy::Untagged);
    ContainerPolicy::try_from(&policy).map_err(|error| {
        MdocEnvelopeError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
            error.reason(),
            (MdocEnvelopeError::UnsupportedOperation).into(),
        ))
    })
}
