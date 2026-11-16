// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use buffa::sensitive::List;
use serde::{
    de::{self, value::MapAccessDeserializer, MapAccess, Visitor},
    Deserialize, Deserializer, Serialize, Serializer,
};

use crate::generated::legacy_disclosure_policy::{
    __buffa::oneof::legacy_predicate_operand::Kind, LegacyPredicateOperand,
};
use crate::GuardedBytes;

pub(crate) fn serialize_octets<S: Serializer>(
    octets: &GuardedBytes,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    octets.as_slice().serialize(serializer)
}

pub(crate) fn deserialize_octets<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<GuardedBytes, D::Error> {
    // Legacy JSON represents bytes as integer arrays. Buffa's list wipes
    // earlier elements on a malformed octet or an incomplete array.
    let octets = List::<u8>::deserialize(deserializer)?;
    Ok(octets.to_vec().into())
}
/// Unit token in the legacy disclosure policy.
const NONE: &str = "None";

pub(crate) fn deserialize_none<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<bool, D::Error> {
    <()>::deserialize(deserializer)?;
    Ok(true)
}

impl Serialize for LegacyPredicateOperand {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.kind {
            Some(Kind::None(true)) => serializer.serialize_str(NONE),
            Some(Kind::None(false)) | None => {
                Err(serde::ser::Error::custom("invalid predicate operand"))
            }
            Some(kind) => kind.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for LegacyPredicateOperand {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Dispatch on the JSON shape so each payload decodes directly into its
        // generated owner. Serde's untagged fallback would buffer the payload.
        struct OperandVisitor;
        impl<'de> Visitor<'de> for OperandVisitor {
            type Value = LegacyPredicateOperand;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a legacy disclosure policy operand")
            }

            fn visit_str<E: de::Error>(self, marker: &str) -> Result<Self::Value, E> {
                if marker != NONE {
                    return Err(E::custom("invalid predicate operand"));
                }
                Ok(LegacyPredicateOperand::default().with_kind(Kind::None(true)))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let kind = Kind::deserialize(MapAccessDeserializer::new(&mut map))
                    .map_err(|_| de::Error::custom("invalid predicate operand"))?;
                if map.next_key::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom("invalid predicate operand"));
                }
                let mut operand = LegacyPredicateOperand::default();
                operand.kind = Some(kind);
                Ok(operand)
            }
        }

        deserializer.deserialize_any(OperandVisitor)
    }
}
