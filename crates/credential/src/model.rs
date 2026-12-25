// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_credential_audit::QeaaCompliance;
use reallyme_credential_claims::{
    ClaimsCommitment, CredentialAlgorithm, PublicKeyRef, PublicKeyRepresentation, Signature,
};
use reallyme_credential_status::StatusPurpose;
use zeroize::{Zeroize, ZeroizeOnDrop};

include!("generated/model_symbols_api.rs");

include!("generated/model_models_api.rs");

impl core::fmt::Debug for CredentialEnvelope {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("CredentialEnvelope")
            .field("kind", &self.kind)
            .field("profile_id", &self.profile_id)
            .field("assurance", &self.assurance)
            .field("issuer_identifier", &self.issuer_identifier)
            .field("issuer_country", &self.issuer_country)
            .field("valid_from", &self.valid_from)
            .field("valid_until", &self.valid_until)
            .field("status", &self.status)
            .field("subject", &self.subject)
            .field("claims_commitment", &self.claims_commitment)
            .field("qeaa_compliance", &self.qeaa_compliance.is_some())
            .field("issuer_signature", &self.issuer_signature)
            .finish()
    }
}

impl core::fmt::Debug for CredentialSubject {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("CredentialSubject")
            .field(
                "credential_subject_identifier",
                &self.credential_subject_identifier,
            )
            .field("holder_binding", &self.holder_binding)
            .finish()
    }
}

impl core::fmt::Debug for IssuerIdentifier {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Did(value) => formatter
                .debug_tuple("Did")
                .field(&redacted_len(value.len()))
                .finish(),
            Self::X509Subject(value) => formatter.debug_tuple("X509Subject").field(value).finish(),
            Self::PublicKey(value) => formatter.debug_tuple("PublicKey").field(value).finish(),
            Self::FederationEntityId(value) => formatter
                .debug_tuple("FederationEntityId")
                .field(&redacted_len(value.len()))
                .finish(),
            Self::OpaqueIdentifier(value) => formatter
                .debug_tuple("OpaqueIdentifier")
                .field(&redacted_len(value.len()))
                .finish(),
            Self::Uri(value) => formatter
                .debug_tuple("Uri")
                .field(&redacted_len(value.len()))
                .finish(),
        }
    }
}

impl core::fmt::Debug for CredentialSubjectIdentifier {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Did(value) => formatter
                .debug_tuple("Did")
                .field(&redacted_len(value.len()))
                .finish(),
            Self::X509Subject(value) => formatter.debug_tuple("X509Subject").field(value).finish(),
            Self::PublicKey(value) => formatter.debug_tuple("PublicKey").field(value).finish(),
            Self::FederationEntityId(value) => formatter
                .debug_tuple("FederationEntityId")
                .field(&redacted_len(value.len()))
                .finish(),
            Self::OpaqueIdentifier(value) => formatter
                .debug_tuple("OpaqueIdentifier")
                .field(&redacted_len(value.len()))
                .finish(),
            Self::Uri(value) => formatter
                .debug_tuple("Uri")
                .field(&redacted_len(value.len()))
                .finish(),
        }
    }
}

impl core::fmt::Debug for PublicKeyIdentity {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("PublicKeyIdentity")
            .field("alg", &self.alg)
            .field("public_key", &self.public_key)
            .finish()
    }
}

impl core::fmt::Debug for X509SubjectReference {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::CertificateSha256(_) => formatter.write_str("CertificateSha256([REDACTED])"),
            Self::IssuerAndSerial {
                issuer_name_der,
                serial_number,
            } => formatter
                .debug_struct("IssuerAndSerial")
                .field("issuer_name_der", &redacted_len(issuer_name_der.len()))
                .field("serial_number", &redacted_len(serial_number.len()))
                .finish(),
            Self::ValidatedCertificateDer(value) => formatter
                .debug_tuple("ValidatedCertificateDer")
                .field(&redacted_len(value.len()))
                .finish(),
        }
    }
}

impl core::fmt::Debug for HolderBinding {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::CryptographicKey(key) => formatter
                .debug_tuple("CryptographicKey")
                .field(key)
                .finish(),
            Self::ClaimsBased(claims) => formatter
                .debug_tuple("ClaimsBased")
                .field(&redacted_len(claims.len()))
                .finish(),
            Self::BearerWithoutBinding => formatter.write_str("BearerWithoutBinding"),
        }
    }
}

impl core::fmt::Debug for CredentialStatus {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("CredentialStatus")
            .field("status_list_url", &redacted_len(self.status_list_url.len()))
            .field("status_list_id", &redacted_len(self.status_list_id.len()))
            .field("status_list_index", &self.status_list_index)
            .field("purpose", &self.purpose)
            .finish()
    }
}

impl Zeroize for CredentialEnvelope {
    fn zeroize(&mut self) {
        self.profile_id.zeroize();
        self.issuer_identifier.zeroize();
        self.issuer_country.zeroize();
        self.status.zeroize();
        self.subject.zeroize();
        self.claims_commitment.zeroize();
        if let Some(qeaa) = &mut self.qeaa_compliance {
            zeroize_qeaa(qeaa);
        }
        self.issuer_signature.zeroize();
    }
}

impl Drop for CredentialEnvelope {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for CredentialEnvelope {}

impl Zeroize for CredentialSubject {
    fn zeroize(&mut self) {
        self.credential_subject_identifier.zeroize();
        self.holder_binding.zeroize();
    }
}

impl Drop for CredentialSubject {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for CredentialSubject {}

impl Zeroize for X509SubjectReference {
    fn zeroize(&mut self) {
        match self {
            Self::CertificateSha256(value) => value.zeroize(),
            Self::IssuerAndSerial {
                issuer_name_der,
                serial_number,
            } => {
                issuer_name_der.zeroize();
                serial_number.zeroize();
            }
            Self::ValidatedCertificateDer(value) => value.zeroize(),
        }
    }
}

impl Drop for X509SubjectReference {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for X509SubjectReference {}

impl Zeroize for PublicKeyIdentity {
    fn zeroize(&mut self) {
        self.alg = CredentialAlgorithm::Unspecified;
        self.public_key.zeroize();
    }
}

impl Drop for PublicKeyIdentity {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PublicKeyIdentity {}

impl Zeroize for HolderBinding {
    fn zeroize(&mut self) {
        match self {
            Self::CryptographicKey(value) => value.zeroize(),
            Self::ClaimsBased(values) => values.zeroize(),
            Self::BearerWithoutBinding => {}
        }
    }
}

impl Drop for HolderBinding {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for HolderBinding {}

impl Zeroize for CredentialStatus {
    fn zeroize(&mut self) {
        self.status_list_url.zeroize();
        self.status_list_id.zeroize();
    }
}

impl Drop for CredentialStatus {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for CredentialStatus {}

fn zeroize_qeaa(qeaa: &mut QeaaCompliance) {
    qeaa.qtsp.tsp_name.zeroize();
    qeaa.qtsp.tsp_id.zeroize();
    qeaa.policies.policy_id.zeroize();
    qeaa.policies.standards.zeroize();
    qeaa.issuer_credential.cert_fingerprint_sha256.zeroize();
    qeaa.issuer_credential.cert_chain_der.zeroize();
    qeaa.issuer_credential.trusted_list_ref.zeroize();
    qeaa.issuer_credential.policy_oids.zeroize();
    qeaa.issuer_credential.qcstatements_oids.zeroize();
    qeaa.key_management.signing_key_id.zeroize();
    qeaa.identity_proofing.standard.zeroize();
    qeaa.identity_proofing.evidence_ref.zeroize();
    qeaa.identity_proofing.evidence_hash.zeroize();
    qeaa.audit.audit_standard.zeroize();
    qeaa.audit.audit_report_ref.zeroize();
    qeaa.audit.audit_report_hash.zeroize();
    qeaa.revocation.signing_key_id.zeroize();
}

fn redacted_len(len: usize) -> RedactedLen {
    RedactedLen { len }
}

struct RedactedLen {
    len: usize,
}

impl core::fmt::Debug for RedactedLen {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("redacted")
            .field("len", &self.len)
            .finish()
    }
}
