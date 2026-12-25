// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use ciborium::value::Value;

use crate::MdocEnvelopeError;
use reallyme_cose::{
    cose_sign1, cose_sign1_with_signature_algorithm_and_external_aad, cose_verify1,
    cose_verify1_with_x5chain_and_exact_algorithm, Algorithm, CosePolicy, CoseSign1EncodeOptions,
    CoseSignatureAlgorithm, X5ChainHeaderPlacement,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

mod resolve_suite;
mod sign_suite;
mod suite_policy;
mod verify_suites;
pub use reallyme_ssi_proto::generated::proto::identity::credential::v1::{
    MdocIssuerAuthenticationPolicy, MdocIssuerAuthenticationReceipt, MdocIssuerAuthenticationSuite,
    MdocIssuerCertificatePathValidation, MdocMlDsa87IssuerCertificatePathValidation,
    MdocPassportIssuerProfile,
};
pub use verify_suites::{
    validate_ml_dsa_x5chain_issuer_auth, validate_x5chain_issuer_auth_with_policy,
};

include!("generated/issuer_auth_providers_api.rs");

include!("generated/issuer_auth_models_api.rs");

impl IssuerAuthSigner for CoseIssuerAuthSigner<'_> {
    fn sign_issuer_auth(&self, mso_cbor: &[u8]) -> Result<Vec<u8>, MdocEnvelopeError> {
        cose_sign1(self.alg, mso_cbor, self.private_key, self.kid)
            .map(|signed| signed.to_vec())
            .map_err(|error| {
                MdocEnvelopeError::Upstream(
                    reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
                        error.reason(),
                        (MdocEnvelopeError::Signing).into(),
                    ),
                )
            })
    }
}

impl IssuerAuthSigner for CoseX5ChainIssuerAuthSigner<'_> {
    fn sign_issuer_auth(&self, mso_cbor: &[u8]) -> Result<Vec<u8>, MdocEnvelopeError> {
        if self.x5chain_der.is_empty() {
            return Err(MdocEnvelopeError::Signing);
        }
        if let Some(leaf_algorithm) = resolve_suite::ml_dsa_leaf_algorithm(self.algorithm) {
            sign_suite::validate_ml_dsa_key(self, leaf_algorithm)?;
        }
        if matches!(
            self.algorithm,
            CoseSignatureAlgorithm::Es384 | CoseSignatureAlgorithm::Es512
        ) {
            return sign_suite::sign(self, mso_cbor);
        }
        // ISO/IEC 18013-5 fixes issuerAuth x5chain in the unprotected bucket,
        // even though RFC 9360 permits application profiles to choose either.
        let options = CoseSign1EncodeOptions::new()
            .with_x5chain_der(self.x5chain_der.to_vec())
            .with_x5chain_header_placement(X5ChainHeaderPlacement::Unprotected);
        cose_sign1_with_signature_algorithm_and_external_aad(
            self.algorithm,
            mso_cbor,
            self.private_key,
            self.kid,
            &[],
            options,
        )
        .map(|signed| signed.to_vec())
        .map_err(|error| {
            MdocEnvelopeError::Upstream(
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
                    error.reason(),
                    (MdocEnvelopeError::Signing).into(),
                ),
            )
        })
    }
}

fn validate_issuer_auth_impl(
    issuer_auth: &[u8],
    issuer_public_key_resolver: impl Fn(Algorithm, &[u8]) -> Option<Vec<u8>>,
) -> Result<Zeroizing<Vec<u8>>, MdocEnvelopeError> {
    cose_verify1(issuer_auth, |algorithm, kid| {
        // A primitive-only resolver cannot authorize a curve-dependent legacy
        // registration. Explicit ISO suites use the separate policy API.
        let primitive = algorithm.crypto_algorithm().ok()?;
        issuer_public_key_resolver(primitive, kid)
    })
    .map_err(|error| {
        MdocEnvelopeError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
            error.reason(),
            (MdocEnvelopeError::InvalidSignature).into(),
        ))
    })
}

fn validate_x5chain_issuer_auth_impl(
    issuer_auth: &[u8],
    trust_resolver: impl FnOnce(&[Vec<u8>], u64) -> Option<MdocCertificatePathValidation>,
) -> Result<ValidatedX5ChainIssuerAuth, MdocEnvelopeError> {
    validate_x5chain_issuer_auth_with_profile(
        issuer_auth,
        crate::MdocValidationProfile::default(),
        trust_resolver,
    )
}

fn validate_x5chain_issuer_auth_with_profile_impl(
    issuer_auth: &[u8],
    profile: crate::MdocValidationProfile,
    trust_resolver: impl FnOnce(&[Vec<u8>], u64) -> Option<MdocCertificatePathValidation>,
) -> Result<ValidatedX5ChainIssuerAuth, MdocEnvelopeError> {
    let policy = CosePolicy::new()
        .allow_cose_algorithm(CoseSignatureAlgorithm::Es256)
        .map_err(|error| {
            MdocEnvelopeError::Upstream(
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
                    error.reason(),
                    MdocEnvelopeError::InvalidSignature.into(),
                ),
            )
        })?
        .with_allow_unprotected_x5chain(true);
    authenticate_with_policy(
        issuer_auth,
        profile,
        &policy,
        None,
        |algorithm, certificates, signed| {
            if algorithm != CoseSignatureAlgorithm::Es256 {
                return None;
            }
            trust_resolver(certificates, signed)
        },
    )
}

fn authenticate_with_policy(
    issuer_auth: &[u8],
    profile: crate::MdocValidationProfile,
    policy: &CosePolicy,
    expected_placement: Option<X5ChainHeaderPlacement>,
    trust_resolver: impl FnOnce(
        CoseSignatureAlgorithm,
        &[Vec<u8>],
        u64,
    ) -> Option<MdocCertificatePathValidation>,
) -> Result<ValidatedX5ChainIssuerAuth, MdocEnvelopeError> {
    let mso_signing_time_unix = Zeroizing::new(unverified_mso_signing_time(issuer_auth, profile)?);
    let mut certificate_windows = Zeroizing::new(None);
    let verified = cose_verify1_with_x5chain_and_exact_algorithm(
        issuer_auth,
        policy,
        |algorithm, certificates| {
            let mut validated = trust_resolver(algorithm, certificates, *mso_signing_time_unix)?;
            if validated.not_before_unix > validated.not_after_unix
                || validated.iaca_not_before_unix > validated.iaca_not_after_unix
            {
                return None;
            }
            *certificate_windows = Some((
                validated.not_before_unix,
                validated.not_after_unix,
                validated.iaca_not_before_unix,
                validated.iaca_not_after_unix,
            ));
            // The shared verifier wraps this move directly in its protected key
            // resolution owner. The resolver output wipes all remaining metadata.
            Some(std::mem::take(&mut *validated.public_key))
        },
    )
    .map_err(|error| {
        MdocEnvelopeError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
            error.reason(),
            (MdocEnvelopeError::InvalidSignature).into(),
        ))
    })?;
    if expected_placement.is_some_and(|placement| placement != verified.x5chain_header_placement) {
        return Err(MdocEnvelopeError::InvalidSignature);
    }
    // Establish SSI's protected receipt before any subsequent MSO or time
    // validation can fail. Certificate ownership is transferred, never cloned.
    let mut receipt = ValidatedX5ChainIssuerAuth {
        payload: verified.payload,
        x5chain_der: verified.x5chain_der,
        certificate_not_before_unix: 0,
        certificate_not_after_unix: 0,
        iaca_not_before_unix: 0,
        iaca_not_after_unix: 0,
    };
    validate_authenticated_mso(&receipt.payload, profile, &mso_signing_time_unix)?;
    let (
        certificate_not_before_unix,
        certificate_not_after_unix,
        iaca_not_before_unix,
        iaca_not_after_unix,
    ) = certificate_windows
        .as_ref()
        .ok_or(MdocEnvelopeError::InvalidSignature)?;
    if *mso_signing_time_unix < *certificate_not_before_unix
        || *mso_signing_time_unix > *certificate_not_after_unix
    {
        return Err(MdocEnvelopeError::InvalidSignature);
    }
    receipt.certificate_not_before_unix = *certificate_not_before_unix;
    receipt.certificate_not_after_unix = *certificate_not_after_unix;
    receipt.iaca_not_before_unix = *iaca_not_before_unix;
    receipt.iaca_not_after_unix = *iaca_not_after_unix;
    Ok(receipt)
}

fn validate_authenticated_mso(
    payload: &[u8],
    profile: crate::MdocValidationProfile,
    mso_signing_time_unix: &u64,
) -> Result<(), MdocEnvelopeError> {
    let authenticated_mso = crate::cbor::decode_mso_cbor_with_profile(payload, profile)?;
    if authenticated_mso.validity_info.signed != *mso_signing_time_unix {
        return Err(MdocEnvelopeError::InvalidSignature);
    }
    if !profile.accepts_version(&authenticated_mso.version) {
        return Err(MdocEnvelopeError::InvalidInput(
            crate::MdocInvalidInputReason::UnsupportedMsoVersion,
        ));
    }
    // The certificate callback needs the unverified signing time to choose a
    // path, but only the authenticated MSO may determine semantic validity.
    // Validate its intrinsic window before applying certificate-time policy so
    // malformed signed data retains the stable, domain-specific error.
    crate::validity::validate_validity_window(&authenticated_mso.validity_info)?;
    Ok(())
}

fn unverified_mso_signing_time(
    issuer_auth: &[u8],
    profile: crate::MdocValidationProfile,
) -> Result<u64, MdocEnvelopeError> {
    let issuer_auth = crate::cbor::cbor_bytes_to_value(issuer_auth).map_err(|source| {
        MdocEnvelopeError::from_component(source, MdocEnvelopeError::InvalidSignature)
    })?;
    let body = match issuer_auth.as_value() {
        Value::Tag(18, body) => body.as_ref(),
        value => value,
    };
    let Value::Array(fields) = body else {
        return Err(MdocEnvelopeError::InvalidSignature);
    };
    let [_, _, Value::Bytes(payload), _] = fields.as_slice() else {
        return Err(MdocEnvelopeError::InvalidSignature);
    };
    let mso = crate::cbor::decode_mso_cbor_with_profile(payload, profile).map_err(|source| {
        MdocEnvelopeError::from_component(source, MdocEnvelopeError::InvalidSignature)
    })?;
    Ok(mso.validity_info.signed)
}
