// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::json::canonical_json;
use crate::{
    ArtifactDigest, BoundedText, ProtocolProfile, RegistrationError, RegistrationErrorReason,
    WalletRelyingParty,
};

include!("generated/document_models_api.rs");

include!("generated/document_methods_api.rs");

impl PreparedRegistrarRegistrationDocument {
    const fn profile_impl(&self) -> ProtocolProfile {
        self.profile
    }

    fn internal_relying_party_id_impl(&self) -> &str {
        self.internal_relying_party_id.expose()
    }

    const fn desired_state_revision_impl(&self) -> u64 {
        self.desired_state_revision
    }

    const fn normalized_content_digest_impl(&self) -> ArtifactDigest {
        self.normalized_content_digest
    }

    const fn encoded_document_digest_impl(&self) -> ArtifactDigest {
        self.encoded_document_digest
    }

    fn expose_encoded_document_impl(&self) -> &[u8] {
        &self.encoded_document
    }
}

include!("generated/document_operations_api.rs");

fn prepare_registration_document_impl(
    profile: ProtocolProfile,
    internal_relying_party_id: &str,
    desired_state_revision: u64,
    relying_party: &WalletRelyingParty,
) -> Result<PreparedRegistrarRegistrationDocument, RegistrationError> {
    if desired_state_revision == 0 {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::InvalidField,
        ));
    }
    let (normalized, mut encoded_document) = match profile {
        ProtocolProfile::Ts5V1_6 => {
            if relying_party.source_profile() != ProtocolProfile::Ts5V1_6
                || relying_party.canonical_source().is_empty()
            {
                return Err(RegistrationError::from_reason(
                    RegistrationErrorReason::PayloadShapeMismatch,
                ));
            }
            let normalized = Zeroizing::new(relying_party.canonical_source().to_vec());
            let encoded = normalized.clone();
            (normalized, encoded)
        }
        ProtocolProfile::Ts5V1_5 | ProtocolProfile::EuReferenceLegacyV0_2_2 => {
            // Both digests must describe the same projection. Only the reference
            // profile wraps that record in an array for transport.
            let wire =
                reallyme_ssi_proto::generated::legacy_registration::LegacyWalletRelyingParty::from(
                    relying_party,
                );
            let normalized = Zeroizing::new(canonical_json(&wire)?);
            let encoded = if profile == ProtocolProfile::EuReferenceLegacyV0_2_2 {
                let array =
                    buffa::json::encode_guarded_json_array(&[wire], crate::json::MAX_JSON_BYTES)
                        .map_err(|_| {
                            RegistrationError::from_reason(
                                RegistrationErrorReason::SerializationFailed,
                            )
                        })?;
                Zeroizing::new(crate::json::canonical_bytes(&array)?)
            } else {
                normalized.clone()
            };
            (normalized, encoded)
        }
    };
    Ok(PreparedRegistrarRegistrationDocument {
        profile,
        internal_relying_party_id: BoundedText::try_new(internal_relying_party_id)?,
        desired_state_revision,
        normalized_content_digest: ArtifactDigest::of(&normalized),
        encoded_document_digest: ArtifactDigest::of(&encoded_document),
        encoded_document: core::mem::take(&mut *encoded_document),
    })
}
