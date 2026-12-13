// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! DID Core's externally defined string-or-array controller syntax.

use crate::generated::legacy_did_document::{
    __buffa::oneof::legacy_controller::Kind, LegacyController, LegacyControllers,
};
use crate::GuardedJsonString;
use core::fmt;
use serde::{
    de::{SeqAccess, Visitor},
    Deserialize, Deserializer, Serialize, Serializer,
};

impl Serialize for LegacyController {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.kind {
            Some(Kind::Single(value)) => value.serialize(serializer),
            Some(Kind::Multiple(values)) => values.values.serialize(serializer),
            None => Err(serde::ser::Error::custom("missing DID controller")),
        }
    }
}
impl<'de> Deserialize<'de> for LegacyController {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ControllerVisitor;
        impl<'de> Visitor<'de> for ControllerVisitor {
            type Value = LegacyController;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a DID controller string or array of strings")
            }
            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(LegacyController::default().with_kind(Kind::Single(value.to_owned().into())))
            }
            fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(LegacyController::default().with_kind(Kind::Single(value.into())))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                let mut values = LegacyControllers::default();
                while let Some(value) = sequence.next_element::<GuardedJsonString>()? {
                    values.values.push(value);
                }
                Ok(LegacyController::default().with_kind(Kind::Multiple(Box::new(values))))
            }
        }
        deserializer.deserialize_any(ControllerVisitor)
    }
}
