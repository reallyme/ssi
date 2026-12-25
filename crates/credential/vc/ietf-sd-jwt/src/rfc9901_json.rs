// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Preserve SSI's existing artifact JSON through generated guarded records.

use reallyme_ssi_proto::generated::legacy_credential::{
    LegacyDisclosureRecord, LegacySdJwtArtifact,
};

use crate::rfc9901::{DisclosureRecord, SdJwtArtifact};

impl From<&DisclosureRecord> for LegacyDisclosureRecord {
    fn from(value: &DisclosureRecord) -> Self {
        Self::default()
            .with_path(value.path.clone())
            .with_encoded(value.encoded.clone())
            .with_digest(value.digest.clone())
    }
}

impl From<&LegacyDisclosureRecord> for DisclosureRecord {
    fn from(value: &LegacyDisclosureRecord) -> Self {
        Self {
            path: value.path.as_ref().to_owned(),
            encoded: value.encoded.as_ref().to_owned(),
            digest: value.digest.as_ref().to_owned(),
        }
    }
}

impl From<&SdJwtArtifact> for LegacySdJwtArtifact {
    fn from(value: &SdJwtArtifact) -> Self {
        let mut wire = Self::default().with_issuer_signed_jwt(value.issuer_signed_jwt.clone());
        wire.disclosures = value.disclosures.iter().cloned().map(Into::into).collect();
        wire.kb_jwt = value.kb_jwt.clone().map(Into::into);
        wire.records = value
            .records
            .iter()
            .map(LegacyDisclosureRecord::from)
            .collect();
        wire
    }
}

impl From<&LegacySdJwtArtifact> for SdJwtArtifact {
    fn from(wire: &LegacySdJwtArtifact) -> Self {
        // Copy into the supported domain record only after every nested
        // record and disclosure has decoded under its generated owner.
        Self {
            issuer_signed_jwt: wire.issuer_signed_jwt.as_ref().to_owned(),
            disclosures: wire
                .disclosures
                .iter()
                .map(|value| value.as_ref().to_owned())
                .collect(),
            kb_jwt: wire.kb_jwt.as_deref().map(str::to_owned),
            records: wire.records.iter().map(DisclosureRecord::from).collect(),
        }
    }
}
