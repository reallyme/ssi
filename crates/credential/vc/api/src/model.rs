// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use std::collections::BTreeMap;

use crypto_core::Algorithm as CryptoAlg;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use identity_credential_claims_core::ClaimsRegistry;
use reallyme_credential::committed::model::{
    AssuranceLevel, CommitmentLimits, CredentialEnvelope, CredentialKind, CredentialStatus,
    CredentialSubject, DomainTags, IssuerIdentifier, PublicKeyRef, SubjectPrivateBundle,
};
use reallyme_credential_audit::QeaaCompliance;

include!("generated/model_models_api.rs");

include!("generated/model_api.rs");

include!("generated/model_methods_api.rs");

impl IssuerSigning {
    fn new_impl(alg: CryptoAlg, private_key: Vec<u8>) -> Self {
        Self {
            alg,
            private_key: Zeroizing::new(private_key),
        }
    }

    pub(crate) fn private_key_bytes(&self) -> &[u8] {
        self.private_key.as_slice()
    }
}

impl core::fmt::Debug for IssuedCredential {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("IssuedCredential([REDACTED])")
    }
}

impl Zeroize for IssuedCredential {
    fn zeroize(&mut self) {
        self.envelope.zeroize();
        self.subject_bundle.zeroize();
    }
}

impl Drop for IssuedCredential {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for IssuedCredential {}

impl core::fmt::Debug for IssuedAndEncoded {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("IssuedAndEncoded")
            .field("public_format", &self.public_format)
            .field("public_bytes", &"[REDACTED]")
            .field("envelope", &"[REDACTED]")
            .field("subject_bundle", &"[REDACTED]")
            .finish()
    }
}

impl Zeroize for IssuedAndEncoded {
    fn zeroize(&mut self) {
        self.public_bytes.zeroize();
        self.envelope.zeroize();
        self.subject_bundle.zeroize();
    }
}

impl Drop for IssuedAndEncoded {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for IssuedAndEncoded {}

include!("generated/model_result_api.rs");

impl core::fmt::Debug for CredentialProfile {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Custom(profile) => formatter.debug_tuple("Custom").field(profile).finish(),
        }
    }
}

impl core::fmt::Debug for CustomProfile {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("CustomProfile")
            .field("claimset_id", &redacted_len(self.claimset_id.len()))
            .field("kind", &self.kind)
            .field("assurance", &self.assurance)
            .field("domain_tags", &self.domain_tags)
            .field("limits", &self.limits)
            .field("registry_claims", &self.registry.claims.len())
            .field("require_qeaa", &self.require_qeaa)
            .field("required_claim_ids", &self.required_claim_ids.len())
            .finish()
    }
}

impl core::fmt::Debug for IssueCredentialRequest {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("IssueCredentialRequest")
            .field("profile", &self.profile)
            .field("issuer_identifier", &self.issuer_identifier)
            .field("issuer_verification_key", &self.issuer_verification_key)
            .field("issuer_country", &redacted_len(self.issuer_country.len()))
            .field("subject", &self.subject)
            .field("valid_from", &self.valid_from)
            .field("valid_until", &self.valid_until)
            .field("status", &self.status)
            .field("claims", &self.claims.len())
            .field("qeaa", &self.qeaa.is_some())
            .finish()
    }
}

impl Zeroize for IssueCredentialRequest {
    fn zeroize(&mut self) {
        zeroize_profile(&mut self.profile);
        self.issuer_identifier.zeroize();
        self.issuer_verification_key.zeroize();
        self.issuer_country.zeroize();
        self.subject.zeroize();
        self.valid_from.zeroize();
        self.valid_until.zeroize();
        self.status.zeroize();
        zeroize_claims(&mut self.claims);
        if let Some(qeaa) = &mut self.qeaa {
            zeroize_qeaa(qeaa);
        }
    }
}

impl Drop for IssueCredentialRequest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for IssueCredentialRequest {}

#[cfg(feature = "jwt")]
impl core::fmt::Debug for JwtIssuerConfig {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("JwtIssuerConfig")
            .field("issuer_did", &redacted_len(self.issuer_did.len()))
            .field("issuer_jwk", &"[REDACTED]")
            .finish()
    }
}

#[cfg(feature = "ietf-sd-jwt")]
impl core::fmt::Debug for IetfSdJwtIssuerConfig {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("IetfSdJwtIssuerConfig")
            .field("issuer_jwk", &"[REDACTED]")
            .field("jwt_type", &self.jwt_type)
            .field(
                "include_me_profile_merkle_binding",
                &self.include_me_profile_merkle_binding,
            )
            .field("salt_len", &self.salt_len)
            .finish()
    }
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

fn zeroize_profile(profile: &mut CredentialProfile) {
    let CredentialProfile::Custom(custom) = profile;
    custom.claimset_id.zeroize();
    custom.kind.zeroize();
    custom.assurance.zeroize();
    custom.domain_tags.zeroize();
    custom.limits.max_value_len = 0;
    custom.limits.salt_len = 0;
    zeroize_registry(&mut custom.registry);
    custom.require_qeaa.zeroize();
    custom.required_claim_ids.zeroize();
}

fn zeroize_registry(registry: &mut ClaimsRegistry) {
    registry.claimset_id.zeroize();

    // BTreeMap keys cannot be zeroized in place. Taking ownership lets us wipe
    // both keys and values before their allocations are released.
    let claims = core::mem::take(&mut registry.claims);
    for (mut key, mut definition) in claims {
        key.zeroize();
        definition.claim_id.zeroize();
        definition.encoding.zeroize();
        definition.disclosure.predicates.clear();
        definition.disclosure.allow_reveal = false;
    }
}

pub(crate) fn zeroize_claims(claims: &mut BTreeMap<String, LegacyJsonValue>) {
    let owned = core::mem::take(claims);
    for (mut key, mut value) in owned {
        key.zeroize();
        value.zeroize();
    }
}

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
