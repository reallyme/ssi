// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::json::{deserialize_strict, MAX_JSON_BYTES};
use crate::{
    ArtifactDigest, ProtocolProfile, RegistrationError, RegistrationErrorReason, RegistryPayload,
    RegistryPayloadShape,
};

mod jose;
mod payload;

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "registry_integration_tests.rs"]
mod integration_tests;

pub use jose::ValidatedJwks;

use jose::{parse_protected_header, select_signing_key, JwksDocument};
use payload::{
    decode_compact_payload, parse_selected_payload, validate_compact, validate_profile_shape,
    FreshnessPolicy,
};

const MAX_SIGNER_CERTIFICATE_BYTES: usize = 65_536;
const MAX_SIGNER_CERTIFICATE_CHAIN_BYTES: usize = 262_144;
const MAX_SIGNER_CERTIFICATE_CHAIN_LENGTH: usize = 10;

include!("generated/registry_result_api.rs");

/// Bytes released by a cryptographic backend only after JWS verification.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(super) struct AuthenticatedJws {
    compact_digest: ArtifactDigest,
    payload: Vec<u8>,
    signer_certificate_chain: Option<RegistrarCertificateChain>,
}

impl AuthenticatedJws {
    /// Constructs a receipt at the cryptographic-verifier boundary.
    ///
    /// The outer authenticator independently checks the compact digest and the
    /// decoded payload bytes before accepting this receipt.
    fn try_new(
        compact_jws: &[u8],
        payload: &[u8],
        signer_certificate_chain_der: Vec<Vec<u8>>,
    ) -> Result<Self, RegistrationError> {
        if payload.is_empty() || payload.len() > MAX_JSON_BYTES {
            return Err(RegistrationError::from_reason(
                RegistrationErrorReason::InputTooLarge,
            ));
        }
        Ok(Self {
            compact_digest: ArtifactDigest::of(compact_jws),
            payload: payload.to_vec(),
            signer_certificate_chain: Some(RegistrarCertificateChain::try_from_der(
                signer_certificate_chain_der,
            )?),
        })
    }
}

include!("generated/registry_models_api.rs");

include!("generated/registry_methods_api.rs");

impl RegistrarCertificateChain {
    fn try_from_der(certificates_der: Vec<Vec<u8>>) -> Result<Self, RegistrationError> {
        let mut certificates_der = Zeroizing::new(certificates_der);
        if certificates_der.is_empty() {
            return Err(RegistrationError::from_reason(
                RegistrationErrorReason::MissingSignerCertificate,
            ));
        }
        if certificates_der.len() > MAX_SIGNER_CERTIFICATE_CHAIN_LENGTH {
            return Err(RegistrationError::from_reason(
                RegistrationErrorReason::ResourceLimitExceeded,
            ));
        }
        let mut total = 0_usize;
        let mut parsed_certificates = Vec::new();
        parsed_certificates
            .try_reserve_exact(certificates_der.len())
            .map_err(|_error| {
                RegistrationError::from_reason(RegistrationErrorReason::CapacityUnavailable)
            })?;
        for certificate_der in certificates_der.iter() {
            if certificate_der.is_empty() {
                return Err(RegistrationError::from_reason(
                    RegistrationErrorReason::InvalidCertificate,
                ));
            }
            if certificate_der.len() > MAX_SIGNER_CERTIFICATE_BYTES {
                return Err(RegistrationError::from_reason(
                    RegistrationErrorReason::ResourceLimitExceeded,
                ));
            }
            let parsed =
                reallyme_trust_x509::parse_cert_der(certificate_der).map_err(|_error| {
                    RegistrationError::from_reason(RegistrationErrorReason::InvalidCertificate)
                })?;
            let Some(next_total) = total.checked_add(certificate_der.len()) else {
                return Err(RegistrationError::from_reason(
                    RegistrationErrorReason::ResourceLimitExceeded,
                ));
            };
            total = next_total;
            if total > MAX_SIGNER_CERTIFICATE_CHAIN_BYTES {
                return Err(RegistrationError::from_reason(
                    RegistrationErrorReason::ResourceLimitExceeded,
                ));
            }
            parsed_certificates.push(parsed);
        }
        for (index, certificate) in certificates_der.iter().enumerate() {
            if certificates_der
                .iter()
                .skip(index.checked_add(1).ok_or_else(|| {
                    RegistrationError::from_reason(RegistrationErrorReason::ResourceLimitExceeded)
                })?)
                .any(|candidate| candidate == certificate)
            {
                return Err(RegistrationError::from_reason(
                    RegistrationErrorReason::CertificateProfileMismatch,
                ));
            }
        }
        for pair in parsed_certificates.windows(2) {
            let child = pair.first().ok_or_else(|| {
                RegistrationError::from_reason(RegistrationErrorReason::CertificateProfileMismatch)
            })?;
            let issuer = pair.get(1).ok_or_else(|| {
                RegistrationError::from_reason(RegistrationErrorReason::CertificateProfileMismatch)
            })?;
            let authority_key_mismatch = child
                .authority_key_identifier
                .as_ref()
                .zip(issuer.subject_key_identifier.as_ref())
                .is_some_and(|(authority, subject)| authority != subject);
            if child.profile.issuer != issuer.profile.subject || authority_key_mismatch {
                return Err(RegistrationError::from_reason(
                    RegistrationErrorReason::CertificateProfileMismatch,
                ));
            }
        }
        let leaf_digest = certificates_der
            .first()
            .map(|leaf| ArtifactDigest::of(leaf))
            .ok_or_else(|| {
                RegistrationError::from_reason(RegistrationErrorReason::MissingSignerCertificate)
            })?;
        Ok(Self {
            certificates_der: core::mem::take(&mut *certificates_der),
            leaf_digest,
        })
    }

    fn len_impl(&self) -> usize {
        self.certificates_der.len()
    }

    fn is_empty_impl(&self) -> bool {
        self.certificates_der.is_empty()
    }

    const fn leaf_certificate_digest_impl(&self) -> ArtifactDigest {
        self.leaf_digest
    }

    fn into_der_certificates_impl(mut self) -> Zeroizing<Vec<Vec<u8>>> {
        Zeroizing::new(core::mem::take(&mut self.certificates_der))
    }

    fn exactly_matches(&self, expected: &Self) -> bool {
        self.certificates_der == expected.certificates_der
    }

    fn leaf_der(&self) -> Result<&[u8], RegistrationError> {
        self.certificates_der
            .first()
            .map(Vec::as_slice)
            .ok_or_else(|| {
                RegistrationError::from_reason(RegistrationErrorReason::MissingSignerCertificate)
            })
    }
}

/// Injected cryptographic backend for registrar compact-JWS verification.
///
/// Implementations select a key only from a JWKS response already constrained
/// by the application's accepted `x-jku-url` policy. This trait proves format
/// authentication; issuer trust remains a separate application decision.
trait RegistryJwsVerifier {
    /// Verifies the compact JWS using only the supplied validated JWKS.
    fn verify(
        &self,
        compact_jws: &[u8],
        jwks: &ValidatedJwks,
    ) -> Result<AuthenticatedJws, RegistrationError>;
}

impl AuthenticatedRegistryRecord {
    const fn profile_impl(&self) -> ProtocolProfile {
        self.profile
    }

    const fn payload_shape_impl(&self) -> RegistryPayloadShape {
        self.payload_shape
    }

    const fn payload_digest_impl(&self) -> ArtifactDigest {
        self.payload_digest
    }

    const fn signer_certificate_digest_impl(&self) -> ArtifactDigest {
        self.signer_certificate_digest
    }

    fn take_signer_certificate_chain_impl(&mut self) -> Option<RegistrarCertificateChain> {
        self.signer_certificate_chain.take()
    }

    const fn metadata_impl(&self) -> RegistryMetadata {
        self.metadata
    }

    const fn payload_impl(&self) -> &RegistryPayload {
        &self.payload
    }
}

include!("generated/registry_operations_api.rs");

fn authenticate_registry_record_impl(
    input: RegistryAuthenticationInput<'_>,
) -> Result<AuthenticatedRegistryRecord, RegistrationError> {
    authenticate_registry_record_with_verifier(input, &jose::JoseRegistryJwsVerifier)
}

fn authenticate_registry_record_with_verifier(
    input: RegistryAuthenticationInput<'_>,
    verifier: &dyn RegistryJwsVerifier,
) -> Result<AuthenticatedRegistryRecord, RegistrationError> {
    validate_profile_shape(input.profile, input.payload_shape)?;
    validate_query_shape(input.payload_shape, input.expected_intended_use.as_ref())?;
    let freshness =
        FreshnessPolicy::try_new(input.evaluation_time, input.max_response_age_seconds)?;
    validate_compact(input.compact_jws)?;
    let mut receipt = verifier.verify(input.compact_jws, input.jwks)?;
    if receipt.compact_digest != ArtifactDigest::of(input.compact_jws) {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::AuthenticationReceiptMismatch,
        ));
    }
    let decoded_payload = decode_compact_payload(input.compact_jws)?;
    if decoded_payload.as_slice() != receipt.payload.as_slice() {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::AuthenticationReceiptMismatch,
        ));
    }
    let protected_header = parse_protected_header(input.compact_jws)?;
    let document: JwksDocument = deserialize_strict(input.jwks.expose_body())?;
    let (_jwk, expected_chain) = select_signing_key(document, &protected_header)?;
    let receipt_chain = receipt.signer_certificate_chain.as_ref().ok_or_else(|| {
        RegistrationError::from_reason(RegistrationErrorReason::MissingSignerCertificate)
    })?;
    if !receipt_chain.exactly_matches(&expected_chain) {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::AuthenticationReceiptMismatch,
        ));
    }
    let (payload, metadata) = parse_selected_payload(
        input.profile,
        input.payload_shape,
        &receipt.payload,
        freshness,
    )?;
    if let Some(query) = input.expected_intended_use.as_ref() {
        validate_intended_use_query(&payload, query, input.evaluation_time)?;
    }
    let signer_certificate_digest = receipt_chain.leaf_certificate_digest();
    let signer_certificate_chain = receipt.signer_certificate_chain.take().ok_or_else(|| {
        RegistrationError::from_reason(RegistrationErrorReason::MissingSignerCertificate)
    })?;
    Ok(AuthenticatedRegistryRecord {
        profile: input.profile,
        payload_shape: input.payload_shape,
        payload_digest: ArtifactDigest::of(&receipt.payload),
        signer_certificate_digest,
        signer_certificate_chain: Some(signer_certificate_chain),
        metadata,
        payload,
    })
}

fn validate_query_shape(
    shape: RegistryPayloadShape,
    query: Option<&RegistryIntendedUseQuery<'_>>,
) -> Result<(), RegistrationError> {
    let bindable = matches!(
        shape,
        RegistryPayloadShape::Ts5SignedWrp | RegistryPayloadShape::LegacyRawWrp
    );
    if query.is_some() && !bindable {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::PayloadShapeMismatch,
        ));
    }
    Ok(())
}

fn validate_intended_use_query(
    payload: &RegistryPayload,
    query: &RegistryIntendedUseQuery<'_>,
    evaluation_time: OffsetDateTime,
) -> Result<(), RegistrationError> {
    let RegistryPayload::Wrp(record) = payload else {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::PayloadShapeMismatch,
        ));
    };
    let registered = record.services().iter().any(|service| {
        service.registered_service_identifier() == Some(query.service_id)
            && service.is_active_at(evaluation_time)
            && service.intended_uses().iter().any(|intended_use| {
                intended_use.intended_use_identifier() == query.intended_use_id
                    && intended_use_is_active(
                        record.source_profile(),
                        intended_use,
                        evaluation_time,
                    )
            })
    });
    if !registered {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::SemanticBindingMismatch,
        ));
    }
    Ok(())
}

fn intended_use_is_active(
    profile: ProtocolProfile,
    intended_use: &crate::IntendedUse,
    evaluation_time: OffsetDateTime,
) -> bool {
    let parse = |value: &str| match profile {
        ProtocolProfile::Ts5V1_6 => crate::model::parse_registration_date(value),
        ProtocolProfile::Ts5V1_5 | ProtocolProfile::EuReferenceLegacyV0_2_2 => {
            OffsetDateTime::parse(value, &Rfc3339).map_err(|_error| {
                RegistrationError::from_reason(RegistrationErrorReason::InvalidValidityInterval)
            })
        }
    };
    // A parse failure must not erase an authenticated validity constraint.
    let Ok(created) = intended_use.created_at().map(parse).transpose() else {
        return false;
    };
    let Ok(revoked) = intended_use.revoked_at().map(parse).transpose() else {
        return false;
    };
    created.is_none_or(|value| value <= evaluation_time)
        && revoked.is_none_or(|value| value > evaluation_time)
}
