// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    claim_path, parse_claim_path, validate_claim_payload, validate_claim_value, ClaimType,
    ClaimValue, ClaimsError, ClaimsInvalidReason, ClaimsRegistry, MAX_CLAIMS_PER_REGISTRY,
    MAX_CLAIM_BYTES_VALUE_BYTES,
};
use reallyme_cose::{
    cose_key_from_slice, cose_key_signature_algorithm, cose_key_to_private_bytes,
    cose_key_to_public_bytes, CoseError, CoseSignatureAlgorithm,
};
use reallyme_crypto::sha2::digest as sha2_256_digest;
use reallyme_ssi_proto::generated::legacy_credential::CommitmentEncoding;
use reallyme_trust_x509::{
    certificate_subject_public_key_info, parse_subject_public_key_info_der,
    validate_certificate_der, SubjectPublicKeyAlgorithm,
};
use std::collections::BTreeSet;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

include!("generated/section_01_symbols_api.rs");

// The ZK common-credential-root transcript names its value encoding with 34
// bytes. Keep this bound separate from hash labels so the public envelope can
// carry that exact protocol identifier without widening unrelated labels.
const MAX_COMMITMENT_VALUE_ENCODING_BYTES: usize = 64;

include!("generated/section_01_domain_api.rs");

include!("generated/section_01_models_api.rs");

include!("generated/section_01_providers_api.rs");

include!("generated/section_01_result_api.rs");

impl core::fmt::Debug for ClaimsCommitment {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ClaimsCommitment")
            .field("merkle_root", &redacted_len(self.merkle_root.len()))
            .field("claimset_id", &self.claimset_id)
            .field("hash_alg", &self.hash_alg)
            .field("value_encoding", &self.value_encoding)
            .field("domain_tags", &self.domain_tags)
            .field("limits", &self.limits)
            .finish()
    }
}

impl core::fmt::Debug for DomainTags {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DomainTags")
            .field("clm", &redacted_len(self.clm.len()))
            .field("leaf", &redacted_len(self.leaf.len()))
            .field("node", &redacted_len(self.node.len()))
            .finish()
    }
}

impl core::fmt::Debug for SubjectPrivateBundle {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("SubjectPrivateBundle")
            .field("holder_key", &self.holder_key)
            .field("envelope_hash", &redacted_len(self.envelope_hash.len()))
            .field("issuer_signature", &self.issuer_signature)
            .field("tree", &self.tree)
            .field("claims", &redacted_len(self.claims.len()))
            .finish()
    }
}

impl core::fmt::Debug for PublicKeyRef {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("PublicKeyRef")
            .field("alg", &self.alg)
            .field("reference", &self.reference)
            .field("public_key", &self.public_key)
            .field("assurance", &self.assurance)
            .finish()
    }
}

impl core::fmt::Debug for PublicKeyRepresentation {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (kind, len) = match self {
            Self::JwkJson(value) => ("jwk_json", value.len()),
            Self::CoseKey(value) => ("cose_key", value.len()),
            Self::Multikey(value) => ("multikey", value.len()),
            Self::SubjectPublicKeyInfoDer(value) => ("spki_der", value.len()),
            Self::Raw { bytes, .. } => ("raw", bytes.len()),
        };
        formatter
            .debug_struct("PublicKeyRepresentation")
            .field("kind", &kind)
            .field("bytes", &redacted_len(len))
            .finish()
    }
}

impl core::fmt::Debug for KeyReference {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::DidVerificationMethod(value) => formatter
                .debug_tuple("DidVerificationMethod")
                .field(&redacted_len(value.len()))
                .finish(),
            Self::X509Certificate(value) => formatter
                .debug_tuple("X509Certificate")
                .field(&redacted_len(value.len()))
                .finish(),
            Self::DirectPublicKey => formatter.write_str("DirectPublicKey"),
        }
    }
}

impl core::fmt::Debug for KeyAssurance {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::None => formatter.write_str("None"),
            Self::KeyAttestation(value) => formatter
                .debug_tuple("KeyAttestation")
                .field(&redacted_len(value.len()))
                .finish(),
            Self::HardwareAttestation(value) => formatter
                .debug_tuple("HardwareAttestation")
                .field(&redacted_len(value.len()))
                .finish(),
            Self::X509Chain(value) => formatter
                .debug_tuple("X509Chain")
                .field(&redacted_len(value.len()))
                .finish(),
        }
    }
}

impl core::fmt::Debug for Signature {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Signature")
            .field("verification_key", &self.verification_key)
            .field("raw_rs", &redacted_len(self.raw_rs.len()))
            .finish()
    }
}

impl core::fmt::Debug for ClaimOpening {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ClaimOpening")
            .field("claim_path", &self.claim_path)
            .field("salt", &redacted_len(self.salt.len()))
            .field("value", &redacted_len(self.value.len()))
            .field("index", &self.index)
            .field("merkle_path", &redacted_len(self.merkle_path.len()))
            .finish()
    }
}

impl Zeroize for ClaimsCommitment {
    fn zeroize(&mut self) {
        self.merkle_root.zeroize();
        self.claimset_id.zeroize();
        self.hash_alg.zeroize();
        self.value_encoding.zeroize();
        self.domain_tags.zeroize();
    }
}

impl Drop for ClaimsCommitment {
    fn drop(&mut self) {
        self.zeroize();
    }
}
