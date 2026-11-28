// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validated mapping between the provenance domain owner and protobuf.

use crate::{
    validate_verification_provenance, StandardsVersions, VerificationProvenance,
    VerificationProvenanceError, VerificationProvenanceField, VerificationResolvers,
};
use reallyme_ssi_proto::generated::proto::identity::audit::v1 as pb;

impl TryFrom<&VerificationProvenance> for pb::VerificationProvenance {
    type Error = VerificationProvenanceError;
    fn try_from(value: &VerificationProvenance) -> Result<Self, Self::Error> {
        validate_verification_provenance(value)?;
        Ok(Self {
            evaluated_at_unix: value.evaluated_at_unix,
            valid_at_unix: value.valid_at_unix,
            policy_id: value.policy_id.clone().into(),
            policy_version: value.policy_version.clone().into(),
            standards_versions: pb::StandardsVersions {
                did_me: value.standards_versions.did_me.clone().into(),
                did_web: value.standards_versions.did_web.clone().into(),
                did_ebsi: value.standards_versions.did_ebsi.clone().into(),
                w3c_did_core: value.standards_versions.w3c_did_core.clone().into(),
                openid4vp: value.standards_versions.openid4vp.clone().into(),
                openid4vci: value.standards_versions.openid4vci.clone().into(),
                sd_jwt_vc: value.standards_versions.sd_jwt_vc.clone().into(),
                iso_18013_5: value.standards_versions.iso_18013_5.clone().into(),
                eudi_wallet_arf: value.standards_versions.eudi_wallet_arf.clone().into(),
            }
            .into(),
            trust_snapshot_id: value.trust_snapshot_id.clone().into(),
            status_snapshot_id: value.status_snapshot_id.clone().into(),
            schema_snapshot_id: value.schema_snapshot_id.clone().into(),
            resolvers: pb::VerificationResolvers {
                did_resolver: value.resolvers.did_resolver.clone().into(),
                trust_resolver: value.resolvers.trust_resolver.clone().into(),
                status_resolver: value.resolvers.status_resolver.clone().into(),
            }
            .into(),
            evidence_digest: value.evidence_digest.clone().into(),
            trace_id: value.trace_id.clone().into(),
        })
    }
}

impl TryFrom<pb::VerificationProvenance> for VerificationProvenance {
    type Error = VerificationProvenanceError;
    fn try_from(value: pb::VerificationProvenance) -> Result<Self, Self::Error> {
        let standards_versions =
            value
                .standards_versions
                .as_option()
                .ok_or(VerificationProvenanceError::Missing(
                    VerificationProvenanceField::StandardsVersions,
                ))?;
        let resolvers = value
            .resolvers
            .as_option()
            .ok_or(VerificationProvenanceError::Missing(
                VerificationProvenanceField::Resolvers,
            ))?;
        crate::provenance::validate_time(
            value.evaluated_at_unix,
            VerificationProvenanceField::EvaluatedAt,
        )?;
        crate::provenance::validate_time(
            value.valid_at_unix,
            VerificationProvenanceField::ValidAt,
        )?;
        if value.valid_at_unix > value.evaluated_at_unix {
            return Err(VerificationProvenanceError::InvalidTimeOrder);
        }
        // Screen the guarded graph before copying any text into native owners.
        for (text, field) in [
            (
                value.policy_id.as_ref(),
                VerificationProvenanceField::PolicyId,
            ),
            (
                value.policy_version.as_ref(),
                VerificationProvenanceField::PolicyVersion,
            ),
            (
                value.trust_snapshot_id.as_ref(),
                VerificationProvenanceField::TrustSnapshotId,
            ),
            (
                value.status_snapshot_id.as_ref(),
                VerificationProvenanceField::StatusSnapshotId,
            ),
            (
                value.schema_snapshot_id.as_ref(),
                VerificationProvenanceField::SchemaSnapshotId,
            ),
            (
                value.evidence_digest.as_ref(),
                VerificationProvenanceField::EvidenceDigest,
            ),
            (
                value.trace_id.as_ref(),
                VerificationProvenanceField::TraceId,
            ),
            (
                standards_versions.did_me.as_ref(),
                VerificationProvenanceField::DidMeVersion,
            ),
            (
                standards_versions.did_web.as_ref(),
                VerificationProvenanceField::DidWebVersion,
            ),
            (
                standards_versions.did_ebsi.as_ref(),
                VerificationProvenanceField::DidEbsiVersion,
            ),
            (
                standards_versions.w3c_did_core.as_ref(),
                VerificationProvenanceField::DidCoreVersion,
            ),
            (
                standards_versions.openid4vp.as_ref(),
                VerificationProvenanceField::OpenId4VpVersion,
            ),
            (
                standards_versions.openid4vci.as_ref(),
                VerificationProvenanceField::OpenId4VciVersion,
            ),
            (
                standards_versions.sd_jwt_vc.as_ref(),
                VerificationProvenanceField::SdJwtVcVersion,
            ),
            (
                standards_versions.iso_18013_5.as_ref(),
                VerificationProvenanceField::Iso18013_5Version,
            ),
            (
                standards_versions.eudi_wallet_arf.as_ref(),
                VerificationProvenanceField::EudiWalletArfVersion,
            ),
            (
                resolvers.did_resolver.as_ref(),
                VerificationProvenanceField::DidResolver,
            ),
            (
                resolvers.trust_resolver.as_ref(),
                VerificationProvenanceField::TrustResolver,
            ),
            (
                resolvers.status_resolver.as_ref(),
                VerificationProvenanceField::StatusResolver,
            ),
        ] {
            crate::provenance::validate_text(text, field)?;
        }
        let decoded = Self {
            evaluated_at_unix: value.evaluated_at_unix,
            valid_at_unix: value.valid_at_unix,
            policy_id: value.policy_id.as_ref().to_owned(),
            policy_version: value.policy_version.as_ref().to_owned(),
            standards_versions: StandardsVersions {
                did_me: standards_versions.did_me.as_ref().to_owned(),
                did_web: standards_versions.did_web.as_ref().to_owned(),
                did_ebsi: standards_versions.did_ebsi.as_ref().to_owned(),
                w3c_did_core: standards_versions.w3c_did_core.as_ref().to_owned(),
                openid4vp: standards_versions.openid4vp.as_ref().to_owned(),
                openid4vci: standards_versions.openid4vci.as_ref().to_owned(),
                sd_jwt_vc: standards_versions.sd_jwt_vc.as_ref().to_owned(),
                iso_18013_5: standards_versions.iso_18013_5.as_ref().to_owned(),
                eudi_wallet_arf: standards_versions.eudi_wallet_arf.as_ref().to_owned(),
            },
            trust_snapshot_id: value.trust_snapshot_id.as_ref().to_owned(),
            status_snapshot_id: value.status_snapshot_id.as_ref().to_owned(),
            schema_snapshot_id: value.schema_snapshot_id.as_ref().to_owned(),
            resolvers: VerificationResolvers {
                did_resolver: resolvers.did_resolver.as_ref().to_owned(),
                trust_resolver: resolvers.trust_resolver.as_ref().to_owned(),
                status_resolver: resolvers.status_resolver.as_ref().to_owned(),
            },
            evidence_digest: value.evidence_digest.as_ref().to_owned(),
            trace_id: value.trace_id.as_ref().to_owned(),
        };
        validate_verification_provenance(&decoded)?;
        Ok(decoded)
    }
}
