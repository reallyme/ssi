// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use envelopes_x509::X509Certificate;
use reallyme_ssi_proto::generated::proto::identity::trust::{
    jades::v1::JadesSignedAttributes, x509::v1::CertificateExportResult,
};
use reallyme_trust_core::{TrustConfig, TrustDecision};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::CompactJwsVerificationError;

include!("generated/model_symbols_api.rs");

include!("generated/model_models_api.rs");

include!("generated/model_methods_api.rs");

impl AuthenticatedCompactJws {
    const fn new_impl(
        protected_header_json: Zeroizing<Vec<u8>>,
        payload: Zeroizing<Vec<u8>>,
    ) -> Self {
        Self {
            protected_header_json,
            payload,
        }
    }

    pub(crate) fn protected_header_json(&self) -> &[u8] {
        self.protected_header_json.as_slice()
    }

    pub(crate) fn payload(&self) -> &[u8] {
        self.payload.as_slice()
    }

    pub(crate) fn into_payload(self) -> Zeroizing<Vec<u8>> {
        self.payload
    }
}

include!("generated/model_providers_api.rs");

impl Default for JadesPolicy {
    fn default() -> Self {
        Self {
            // ETSI TS 119 182-1 §5.1.2 delegates algorithm suitability to
            // ETSI TS 119 312. This profile deliberately admits only the
            // implemented non-legacy JOSE suites; it never falls back to `none`
            // or RSA PKCS#1 v1.5.
            allowed_signature_algorithms: vec![
                JadesSignatureAlgorithm::Es256,
                JadesSignatureAlgorithm::EdDsa,
            ],
            maximum_future_skew_seconds: 300,
        }
    }
}

include!("generated/model_result_api.rs");

impl AuthenticatedJades {
    pub(crate) const fn new(
        compact: AuthenticatedCompactJws,
        certificates: Vec<X509Certificate>,
        claimed_signing_time: ClaimedSigningTime,
        signature_algorithm: JadesSignatureAlgorithm,
        encoded_signature_sha256: [u8; 32],
    ) -> Self {
        Self {
            compact,
            certificates,
            claimed_signing_time,
            signature_algorithm,
            encoded_signature_sha256,
        }
    }

    fn payload_impl(&self) -> &[u8] {
        self.compact.payload()
    }

    fn protected_header_json_impl(&self) -> &[u8] {
        self.compact.protected_header_json()
    }

    fn signing_certificate_impl(&self) -> Option<&X509Certificate> {
        self.certificates.first()
    }

    fn presented_certificates_impl(&self) -> &[X509Certificate] {
        &self.certificates
    }

    const fn claimed_signing_time_impl(&self) -> ClaimedSigningTime {
        self.claimed_signing_time
    }

    const fn signature_algorithm_impl(&self) -> JadesSignatureAlgorithm {
        self.signature_algorithm
    }

    const fn encoded_signature_sha256_impl(&self) -> &[u8; 32] {
        &self.encoded_signature_sha256
    }

    pub(crate) fn certificates(&self) -> &[X509Certificate] {
        &self.certificates
    }

    pub(crate) fn into_validated_parts(
        mut self,
    ) -> Option<(
        AuthenticatedCompactJws,
        X509Certificate,
        ClaimedSigningTime,
        JadesSignatureAlgorithm,
    )> {
        if self.certificates.is_empty() {
            return None;
        }
        let signing_certificate = self.certificates.remove(0);
        Some((
            self.compact,
            signing_certificate,
            self.claimed_signing_time,
            self.signature_algorithm,
        ))
    }
}

impl ValidatedJades {
    pub(crate) const fn new(
        compact: AuthenticatedCompactJws,
        signing_certificate: X509Certificate,
        claimed_signing_time: ClaimedSigningTime,
        signature_algorithm: JadesSignatureAlgorithm,
        trust_decision: TrustDecision,
    ) -> Self {
        Self {
            compact,
            signing_certificate,
            claimed_signing_time,
            signature_algorithm,
            trust_decision,
        }
    }

    fn payload_impl(&self) -> &[u8] {
        self.compact.payload()
    }

    const fn signing_certificate_impl(&self) -> &X509Certificate {
        &self.signing_certificate
    }

    fn extract_signer_impl(&self) -> CertificateExportResult {
        CertificateExportResult::default()
            .with_certificate_der(self.signing_certificate.der.clone())
    }

    fn extract_signed_attributes_impl(&self) -> JadesSignedAttributes {
        JadesSignedAttributes::default()
            .with_protected_header_json(self.compact.protected_header_json().to_vec())
    }

    const fn claimed_signing_time_impl(&self) -> ClaimedSigningTime {
        self.claimed_signing_time
    }

    const fn signature_algorithm_impl(&self) -> JadesSignatureAlgorithm {
        self.signature_algorithm
    }

    const fn trust_decision_impl(&self) -> &TrustDecision {
        &self.trust_decision
    }

    fn into_payload_impl(self) -> Zeroizing<Vec<u8>> {
        self.compact.into_payload()
    }
}
