// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    resolve_suite::ResolveSuite, suite_policy, MdocIssuerAuthenticationPolicy,
    MdocIssuerAuthenticationReceipt, MdocIssuerAuthenticationSuite,
    MdocIssuerCertificatePathValidation,
};
use crate::{MdocEnvelopeError, MdocValidationProfile};
use reallyme_cose::containers::{
    verify_container, ContainerContent, ContainerLimits, ContainerVerifyRequest, VerificationSource,
};
use std::cell::{OnceCell, RefCell};
use zeroize::Zeroizing;

/// Authenticate issuerAuth with an explicit, nonempty ISO suite allowlist.
///
/// The resolver validates the original path, document-signer profile and status
/// at the supplied MSO signing time. Its generated receipt must identify the
/// exact requested suite and original leaf SEC1 bytes. SSI checks that binding
/// against the actual named curve in the received certificate, then delegates
/// signature verification to COSE. Current IACA and MSO validity are additionally
/// enforced by the complete document-verification APIs.
///
/// Invalid allowlists return `UnsupportedOperation`; failed trust, suite/key
/// binding, and signature checks return `InvalidSignature`. Existing ES256
/// entry points retain their original policy and resolver contract.
pub fn validate_x5chain_issuer_auth_with_policy(
    issuer_auth: &[u8],
    profile: MdocValidationProfile,
    policy: &MdocIssuerAuthenticationPolicy,
    trust_resolver: impl FnOnce(
        MdocIssuerAuthenticationSuite,
        &[Vec<u8>],
        u64,
    ) -> Option<MdocIssuerCertificatePathValidation>,
) -> Result<MdocIssuerAuthenticationReceipt, MdocEnvelopeError> {
    let suites = suite_policy::checked_suites(policy)?;
    let resolver = ResolveSuite {
        callback: RefCell::new(Some(trust_resolver)),
        signed: Zeroizing::new(super::unverified_mso_signing_time(issuer_auth, profile)?),
        resolved: OnceCell::new(),
    };
    let verified = verify_container(
        ContainerVerifyRequest {
            encoded: issuer_auth,
            content: ContainerContent::Attached,
            external_aad: &[],
            policy: suite_policy::container_policy(profile)?,
            allowed_suites: &suites,
            limits: ContainerLimits::default(),
        },
        VerificationSource::Certificates(&resolver),
    )
    .map_err(|error| {
        MdocEnvelopeError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
            error.reason(),
            (MdocEnvelopeError::InvalidSignature).into(),
        ))
    })?;
    super::validate_authenticated_mso(verified.payload(), profile, &resolver.signed)?;
    let mut resolved = resolver
        .resolved
        .into_inner()
        .ok_or(MdocEnvelopeError::InvalidSignature)?;
    if *resolver.signed < resolved.path.not_before_unix
        || *resolver.signed > resolved.path.not_after_unix
    {
        return Err(MdocEnvelopeError::InvalidSignature);
    }
    let mut receipt = MdocIssuerAuthenticationReceipt {
        suite: resolved.path.suite,
        payload: verified.payload().to_vec().into(),
        x5chain_der: Default::default(),
        certificate_not_before_unix: resolved.path.not_before_unix,
        certificate_not_after_unix: resolved.path.not_after_unix,
        iaca_not_before_unix: resolved.path.iaca_not_before_unix,
        iaca_not_after_unix: resolved.path.iaca_not_after_unix,
    };
    for certificate in resolved.certificates.iter_mut() {
        receipt.x5chain_der.push(std::mem::take(certificate).into());
    }
    Ok(receipt)
}
