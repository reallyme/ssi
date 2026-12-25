// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_credential::LegacySdJwtDisclosure;

use crate::payload::SdJwtDisclosure;

impl From<&SdJwtDisclosure> for LegacySdJwtDisclosure {
    fn from(value: &SdJwtDisclosure) -> Self {
        Self::default()
            .with_salt_b64u(value.salt_b64u.clone())
            .with_key(value.key.clone())
            .with_value(value.value.clone())
    }
}

impl TryFrom<&LegacySdJwtDisclosure> for SdJwtDisclosure {
    type Error = crate::IetfSdJwtVcError;

    fn try_from(wire: &LegacySdJwtDisclosure) -> Result<Self, Self::Error> {
        let value = wire
            .value
            .as_option()
            .ok_or(Self::Error::InvalidDisclosure)?;
        Ok(Self {
            salt_b64u: wire.salt_b64u.as_ref().to_owned(),
            key: wire.key.as_ref().to_owned(),
            value: value.clone(),
        })
    }
}
