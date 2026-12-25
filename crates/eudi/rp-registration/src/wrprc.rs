// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::json::canonical_json;
#[cfg(any(feature = "native", feature = "wasm"))]
use crate::RegistrationErrorReason;
use crate::{ArtifactDigest, BoundedText, RegistrationError};

mod authenticate;
mod binding_json;
mod parse;
#[cfg(any(feature = "native", feature = "wasm"))]
mod proof;

pub use authenticate::authenticate_registration_certificate;
pub use parse::parse_registration_certificate;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use proof::{
    authenticate_presented_wrprc_cose_sign1, authenticate_presented_wrprc_jades,
    authenticate_wrprc_cose_sign1, authenticate_wrprc_jades, RegistrationCertificateCoseAlgorithm,
    RegistrationCertificateCoseAuthenticationInput,
    RegistrationCertificateJadesAuthenticationInput, RegistrationCertificateJadesPolicy,
};

#[cfg(any(feature = "native", feature = "wasm"))]
const MAX_REPRESENTATION_BYTES: usize = 2 * 1_024 * 1_024;
#[cfg(any(feature = "native", feature = "wasm"))]
const MAX_SIGNER_CERTIFICATE_BYTES: usize = 65_536;
#[cfg(any(feature = "native", feature = "wasm"))]
const MAX_SIGNER_CERTIFICATE_CHAIN_LENGTH: usize = 10;
const ETSI_TS_119_475_WRPRC_POLICY_OID: &str = "0.4.0.19475.3.1";

include!("generated/wrprc_models_api.rs");

include!("generated/wrprc_methods_api.rs");

impl RegistrationCertificatePolicy {
    const fn as_oid_impl(self) -> &'static str {
        match self {
            Self::EtsiTs119475Wrprc => ETSI_TS_119_475_WRPRC_POLICY_OID,
        }
    }
}

impl SignedLocalizedText {
    fn language_impl(&self) -> &str {
        self.language.expose()
    }

    fn content_impl(&self) -> &str {
        self.content.expose()
    }

    pub(super) fn new(language: BoundedText, content: BoundedText) -> Self {
        Self { language, content }
    }
}

include!("generated/wrprc_providers_api.rs");

impl RegistrationCertificateBinding {
    #[allow(clippy::too_many_arguments)]
    fn try_new_impl(
        relying_party_id: &str,
        service_id: &str,
        intended_use_id: &str,
        intermediary_association_id: Option<&str>,
        national_register_reference_digest: ArtifactDigest,
        registration_snapshot_digest: ArtifactDigest,
    ) -> Result<Self, RegistrationError> {
        Ok(Self {
            relying_party_id: BoundedText::try_new(relying_party_id)?,
            service_id: BoundedText::try_new(service_id)?,
            intended_use_id: BoundedText::try_new(intended_use_id)?,
            intermediary_association_id: intermediary_association_id
                .map(BoundedText::try_new)
                .transpose()?,
            national_register_reference_digest,
            registration_snapshot_digest,
        })
    }

    fn digest_impl(&self) -> Result<ArtifactDigest, RegistrationError> {
        let canonical = Zeroizing::new(canonical_json(
            &reallyme_ssi_proto::generated::legacy_registration::LegacyRegistrationBinding::from(
                self,
            ),
        )?);
        Ok(ArtifactDigest::of(&canonical))
    }

    fn relying_party_id_impl(&self) -> &str {
        self.relying_party_id.expose()
    }

    fn service_id_impl(&self) -> &str {
        self.service_id.expose()
    }

    fn intended_use_id_impl(&self) -> &str {
        self.intended_use_id.expose()
    }

    fn intermediary_association_id_impl(&self) -> Option<&str> {
        self.intermediary_association_id
            .as_ref()
            .map(BoundedText::expose)
    }

    const fn national_register_reference_digest_impl(&self) -> ArtifactDigest {
        self.national_register_reference_digest
    }

    const fn registration_snapshot_digest_impl(&self) -> ArtifactDigest {
        self.registration_snapshot_digest
    }
}

impl RegistrationCertificateProof {
    fn authenticated_claims_impl(&self) -> Option<&ParsedRegistrationCertificate> {
        self.parsed.as_ref()
    }

    fn presented_certificate_chain_der_impl(&self) -> &[Vec<u8>] {
        &self.presented_certificate_chain_der
    }

    const fn representation_digest_impl(&self) -> ArtifactDigest {
        self.representation_digest
    }

    /// Constructs a receipt after the crate-owned verifier has authenticated
    /// the representation and parsed and time-checked its signed claims.
    #[cfg(any(feature = "native", feature = "wasm"))]
    fn from_verified(
        format: RegistrationCertificateFormat,
        signed_representation: &[u8],
        parsed: ParsedRegistrationCertificate,
        signer_certificate_der: &[u8],
        presented_certificate_chain_der: Vec<Vec<u8>>,
    ) -> Result<Self, RegistrationError> {
        if signed_representation.is_empty()
            || signed_representation.len() > MAX_REPRESENTATION_BYTES
        {
            return Err(RegistrationError::from_reason(
                RegistrationErrorReason::InputTooLarge,
            ));
        }
        if signer_certificate_der.is_empty()
            || signer_certificate_der.len() > MAX_SIGNER_CERTIFICATE_BYTES
        {
            return Err(RegistrationError::from_reason(
                RegistrationErrorReason::MissingSignerCertificate,
            ));
        }
        if !reallyme_trust_x509::validate_certificate_der(signer_certificate_der) {
            return Err(RegistrationError::from_reason(
                RegistrationErrorReason::InvalidCertificate,
            ));
        }
        if presented_certificate_chain_der.is_empty()
            || presented_certificate_chain_der.len() > MAX_SIGNER_CERTIFICATE_CHAIN_LENGTH
            || presented_certificate_chain_der.first().map(Vec::as_slice)
                != Some(signer_certificate_der)
            || presented_certificate_chain_der.iter().any(|certificate| {
                certificate.is_empty()
                    || certificate.len() > MAX_SIGNER_CERTIFICATE_BYTES
                    || !reallyme_trust_x509::validate_certificate_der(certificate)
            })
        {
            return Err(RegistrationError::from_reason(
                RegistrationErrorReason::InvalidCertificate,
            ));
        }
        Ok(Self {
            format,
            representation_digest: ArtifactDigest::of(signed_representation),
            parsed: Some(parsed),
            presented_certificate_chain_der,
        })
    }
}

impl ParsedRegistrationCertificate {
    const fn payload_digest_impl(&self) -> ArtifactDigest {
        self.payload_digest
    }

    fn intended_use_id_impl(&self) -> Option<&str> {
        self.intended_use_id.as_ref().map(BoundedText::expose)
    }

    fn purpose_impl(&self) -> &[SignedLocalizedText] {
        &self.purpose
    }

    fn service_description_impl(&self) -> &[SignedLocalizedText] {
        &self.service_description
    }

    fn privacy_policy_uris_impl(&self) -> &[BoundedText] {
        &self.privacy_policy_uris
    }

    fn relying_party_id_impl(&self) -> &str {
        self.relying_party_id.expose()
    }

    fn intermediary_id_impl(&self) -> Option<&str> {
        self.intermediary_id.as_ref().map(BoundedText::expose)
    }

    fn registry_uri_impl(&self) -> &str {
        self.registry_uri.expose()
    }

    fn status_list_uri_impl(&self) -> &str {
        self.status_list_uri.expose()
    }

    const fn status_list_uri_digest_impl(&self) -> ArtifactDigest {
        self.status_list_uri_digest
    }

    const fn status_list_index_impl(&self) -> u64 {
        self.status_list_index
    }

    const fn issued_at_impl(&self) -> u64 {
        self.issued_at
    }

    const fn expires_at_impl(&self) -> u64 {
        self.expires_at
    }

    const fn certificate_policy_impl(&self) -> RegistrationCertificatePolicy {
        self.certificate_policy
    }

    const fn certificate_policy_uri_digest_impl(&self) -> ArtifactDigest {
        self.certificate_policy_uri_digest
    }

    const fn registry_reference_digest_impl(&self) -> ArtifactDigest {
        self.registry_reference_digest
    }

    fn registered_credential_formats_impl(&self) -> &[RegisteredCredentialFormat] {
        &self.registered_credential_formats
    }

    fn registered_credentials_impl(&self) -> &[crate::CredentialRequest] {
        &self.registered_credentials
    }

    fn authorizes_credential_request(&self, requested: &crate::CredentialRequest) -> bool {
        self.registered_credentials
            .iter()
            .any(|registered| registered.authorizes(requested))
    }
}

impl AuthenticatedRegistrationCertificate {
    fn representations_impl(&self) -> &[AuthenticatedRepresentation] {
        &self.representations
    }

    const fn signer_certificate_digest_impl(&self) -> ArtifactDigest {
        self.signer_certificate_digest
    }

    fn signer_certificate_der_impl(&self) -> Option<&[u8]> {
        self.presented_certificate_chain_der
            .first()
            .map(Vec::as_slice)
    }

    fn presented_certificate_chain_der_impl(&self) -> &[Vec<u8>] {
        &self.presented_certificate_chain_der
    }

    const fn parsed_impl(&self) -> &ParsedRegistrationCertificate {
        &self.parsed
    }

    const fn binding_impl(&self) -> &RegistrationCertificateBinding {
        &self.binding
    }

    fn authorizes_credential_request_impl(&self, requested: &crate::CredentialRequest) -> bool {
        self.parsed.authorizes_credential_request(requested)
    }
}
