// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_registration::LegacyRegistrationBinding;

use super::RegistrationCertificateBinding;

impl From<&RegistrationCertificateBinding> for LegacyRegistrationBinding {
    fn from(binding: &RegistrationCertificateBinding) -> Self {
        let mut wire = LegacyRegistrationBinding::default()
            .with_relying_party_id(binding.relying_party_id().to_owned())
            .with_service_id(binding.service_id().to_owned())
            .with_intended_use_id(binding.intended_use_id().to_owned())
            .with_national_register_reference_digest(
                binding
                    .national_register_reference_digest
                    .as_bytes()
                    .to_vec(),
            )
            .with_registration_snapshot_digest(
                binding.registration_snapshot_digest.as_bytes().to_vec(),
            );
        wire.intermediary_association_id = binding
            .intermediary_association_id()
            .map(|id| id.to_owned().into());
        wire
    }
}
