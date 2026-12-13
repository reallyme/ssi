// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Dispatch the external array-or-string representation without Serde's
//! untagged buffering, which would own identifying strings outside the guards.

use core::fmt;

use serde::{de, Deserialize, Deserializer};

use crate::generated::legacy_registration::{
    __buffa::oneof::legacy_service_reference_identifier::Kind, LegacyServiceReferenceIdentifier,
    LegacyServiceReferenceIdentifiers,
};
use crate::GuardedJsonString;

impl<'de> Deserialize<'de> for LegacyServiceReferenceIdentifier {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(ReferenceVisitor)
    }
}

struct ReferenceVisitor;

impl<'de> de::Visitor<'de> for ReferenceVisitor {
    type Value = LegacyServiceReferenceIdentifier;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a service identifier string or typed identifier array")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(Self::Value::default()
            .with_kind(Kind::CertificateIdentifier(GuardedJsonString::from(value))))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
        Ok(Self::Value::default()
            .with_kind(Kind::CertificateIdentifier(GuardedJsonString::from(value))))
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, sequence: A) -> Result<Self::Value, A::Error> {
        LegacyServiceReferenceIdentifiers::deserialize(de::value::SeqAccessDeserializer::new(
            sequence,
        ))
        .map(|values| Self::Value::default().with_kind(Kind::from(values)))
    }
}
