// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    resolve_suite::{ml_dsa_leaf_algorithm, ResolveSuite},
    suite_policy, MdocCertificatePathValidation, MdocIssuerAuthenticationPolicy,
    MdocIssuerAuthenticationReceipt, MdocIssuerAuthenticationSuite,
    MdocIssuerCertificatePathValidation, ValidatedX5ChainIssuerAuth,
};
use crate::{MdocEnvelopeError, MdocValidationProfile};
use envelopes_x509::certificate_subject_public_key_info;
use reallyme_cose::containers::{
    verify_container, ContainerContent, ContainerLimits, ContainerVerifyRequest, VerificationSource,
};
use reallyme_cose::{CoseError, CosePolicy, CoseSignatureAlgorithm, X5ChainHeaderPlacement};
use std::cell::{OnceCell, RefCell};
use zeroize::Zeroizing;

include!("generated/verify_suites_providers_api.rs");

fn validate_x5chain_issuer_auth_with_policy_impl(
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

fn validate_ml_dsa_x5chain_issuer_auth_impl(
    issuer_auth: &[u8],
    profile: MdocValidationProfile,
    algorithm: CoseSignatureAlgorithm,
    trust_resolver: impl FnOnce(&[Vec<u8>], u64) -> Option<MdocCertificatePathValidation>,
) -> Result<ValidatedX5ChainIssuerAuth, MdocEnvelopeError> {
    let leaf_algorithm =
        ml_dsa_leaf_algorithm(algorithm).ok_or(MdocEnvelopeError::UnsupportedOperation)?;
    let policy = CosePolicy::new()
        .allow_cose_algorithm(algorithm)
        .map_err(|error| {
            MdocEnvelopeError::Upstream(
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
                    error.reason(),
                    MdocEnvelopeError::InvalidSignature.into(),
                ),
            )
        })?
        .with_allow_unprotected_x5chain(true);
    // Apply COSE's encoded limit before reading the unverified MSO signing time.
    if issuer_auth.len() > policy.max_cose_sign1_bytes() {
        return Err(MdocEnvelopeError::Upstream(
            reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
                CoseError::ResourceLimitExceeded.reason(),
                MdocEnvelopeError::InvalidSignature.into(),
            ),
        ));
    }
    super::authenticate_with_policy(
        issuer_auth,
        profile,
        &policy,
        Some(X5ChainHeaderPlacement::Unprotected),
        |selected, chain, signed| {
            if selected != algorithm {
                return None;
            }
            let leaf = certificate_subject_public_key_info(chain.first()?).ok()?;
            if leaf.algorithm != leaf_algorithm {
                return None;
            }
            let path = trust_resolver(chain, signed)?;
            if !reallyme_crypto::operations::constant_time::equal(
                leaf.public_key.as_slice(),
                path.public_key.as_slice(),
            ) || !(path.iaca_not_before_unix..=path.iaca_not_after_unix).contains(&signed)
            {
                return None;
            }
            Some(path)
        },
    )
}
