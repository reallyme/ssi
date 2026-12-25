// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Deterministic validation provenance shared by identity verification results.

use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::screen_text::contains_unsafe_text_chars;

include!("generated/provenance_api.rs");

impl core::fmt::Debug for StandardsVersions {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("StandardsVersions(<redacted>)")
    }
}

impl core::fmt::Debug for VerificationResolvers {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("VerificationResolvers(<redacted>)")
    }
}

impl core::fmt::Debug for VerificationProvenance {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("VerificationProvenance(<redacted>)")
    }
}

fn validate_verification_provenance_impl(
    provenance: &VerificationProvenance,
) -> Result<(), VerificationProvenanceError> {
    validate_time(
        provenance.evaluated_at_unix,
        VerificationProvenanceField::EvaluatedAt,
    )?;
    validate_time(
        provenance.valid_at_unix,
        VerificationProvenanceField::ValidAt,
    )?;
    if provenance.valid_at_unix > provenance.evaluated_at_unix {
        return Err(VerificationProvenanceError::InvalidTimeOrder);
    }
    validate_text(&provenance.policy_id, VerificationProvenanceField::PolicyId)?;
    validate_text(
        &provenance.policy_version,
        VerificationProvenanceField::PolicyVersion,
    )?;
    validate_standard_versions(&provenance.standards_versions)?;
    validate_text(
        &provenance.trust_snapshot_id,
        VerificationProvenanceField::TrustSnapshotId,
    )?;
    validate_text(
        &provenance.status_snapshot_id,
        VerificationProvenanceField::StatusSnapshotId,
    )?;
    validate_text(
        &provenance.schema_snapshot_id,
        VerificationProvenanceField::SchemaSnapshotId,
    )?;
    validate_text(
        &provenance.resolvers.did_resolver,
        VerificationProvenanceField::DidResolver,
    )?;
    validate_text(
        &provenance.resolvers.trust_resolver,
        VerificationProvenanceField::TrustResolver,
    )?;
    validate_text(
        &provenance.resolvers.status_resolver,
        VerificationProvenanceField::StatusResolver,
    )?;
    validate_text(
        &provenance.evidence_digest,
        VerificationProvenanceField::EvidenceDigest,
    )?;
    validate_text(&provenance.trace_id, VerificationProvenanceField::TraceId)
}

fn validate_standard_versions(
    versions: &StandardsVersions,
) -> Result<(), VerificationProvenanceError> {
    for (value, field) in [
        (&versions.did_me, VerificationProvenanceField::DidMeVersion),
        (
            &versions.did_web,
            VerificationProvenanceField::DidWebVersion,
        ),
        (
            &versions.did_ebsi,
            VerificationProvenanceField::DidEbsiVersion,
        ),
        (
            &versions.w3c_did_core,
            VerificationProvenanceField::DidCoreVersion,
        ),
        (
            &versions.openid4vp,
            VerificationProvenanceField::OpenId4VpVersion,
        ),
        (
            &versions.openid4vci,
            VerificationProvenanceField::OpenId4VciVersion,
        ),
        (
            &versions.sd_jwt_vc,
            VerificationProvenanceField::SdJwtVcVersion,
        ),
        (
            &versions.iso_18013_5,
            VerificationProvenanceField::Iso18013_5Version,
        ),
        (
            &versions.eudi_wallet_arf,
            VerificationProvenanceField::EudiWalletArfVersion,
        ),
    ] {
        validate_text(value, field)?;
    }
    Ok(())
}

pub(crate) fn validate_time(
    value: u64,
    field: VerificationProvenanceField,
) -> Result<(), VerificationProvenanceError> {
    if value == 0 {
        return Err(VerificationProvenanceError::Missing(field));
    }
    Ok(())
}

pub(crate) fn validate_text(
    value: &str,
    field: VerificationProvenanceField,
) -> Result<(), VerificationProvenanceError> {
    if value.trim().is_empty() {
        return Err(VerificationProvenanceError::Missing(field));
    }
    if value.len() > MAX_PROVENANCE_TEXT_BYTES {
        return Err(VerificationProvenanceError::TooLarge(field));
    }
    if contains_unsafe_text_chars(value) {
        return Err(VerificationProvenanceError::InvalidCharacters(field));
    }
    Ok(())
}
