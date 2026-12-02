// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_registration::{
    __buffa::oneof::legacy_service_reference_identifier::Kind, LegacyRegistrationIdentifier,
    LegacyServiceReferenceIdentifier, LegacyServiceReferenceIdentifiers,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{RawIdentifier, RawServiceReferenceIdentifier};

impl Serialize for RawServiceReferenceIdentifier {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = match self {
            Self::Typed(values) => LegacyServiceReferenceIdentifier::default().with_kind(
                Kind::from(LegacyServiceReferenceIdentifiers {
                    values: values
                        .iter()
                        .map(|value| LegacyRegistrationIdentifier {
                            identifier: value.identifier.clone(),
                            kind: value.kind.clone(),
                        })
                        .collect::<Vec<_>>()
                        .into(),
                }),
            ),
            Self::CertificateIdentifier(value) => LegacyServiceReferenceIdentifier::default()
                .with_kind(Kind::CertificateIdentifier(value.clone())),
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RawServiceReferenceIdentifier {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut wire = LegacyServiceReferenceIdentifier::deserialize(deserializer)?;
        match wire.kind.as_mut() {
            Some(Kind::Typed(values)) => {
                let values = values
                    .values
                    .iter_mut()
                    .map(|value| RawIdentifier {
                        identifier: core::mem::take(&mut value.identifier),
                        kind: core::mem::take(&mut value.kind),
                    })
                    .collect();
                Ok(Self::Typed(values))
            }
            Some(Kind::CertificateIdentifier(value)) => {
                Ok(Self::CertificateIdentifier(core::mem::take(value)))
            }
            None => Err(serde::de::Error::custom(
                crate::RegistrationError::from_reason(crate::RegistrationErrorReason::MissingField),
            )),
        }
    }
}
