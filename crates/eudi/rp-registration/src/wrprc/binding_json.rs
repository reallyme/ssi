// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_registration::LegacyRegistrationBinding;
use serde::{Serialize, Serializer};

use super::RegistrationCertificateBinding;

impl Serialize for RegistrationCertificateBinding {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut wire = LegacyRegistrationBinding::default()
            .with_relying_party_id(self.relying_party_id().to_owned())
            .with_service_id(self.service_id().to_owned())
            .with_intended_use_id(self.intended_use_id().to_owned())
            .with_national_register_reference_digest(
                self.national_register_reference_digest.as_bytes().to_vec(),
            )
            .with_registration_snapshot_digest(
                self.registration_snapshot_digest.as_bytes().to_vec(),
            );
        wire.intermediary_association_id = self
            .intermediary_association_id()
            .map(|id| id.to_owned().into());
        wire.serialize(serializer)
    }
}
