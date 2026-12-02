// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Preserve the complete Serde unit-enum contract from schema-owned metadata.

use core::{fmt, marker::PhantomData};
use serde::{
    de::{self, DeserializeSeed, EnumAccess, VariantAccess},
    Deserializer, Serializer,
};

#[derive(Debug, thiserror::Error)]
#[error("unsupported legacy value")]
enum LegacyValueErrorReason {
    Unsupported,
    #[error("legacy value collection exceeds its bound")]
    ResourceLimit,
}

/// Validate the schema's enum domain while retaining the original string field.
pub(crate) fn serialize_bound<E: LegacyWireValue, S: Serializer>(
    value: &crate::GuardedJsonString,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let value = parse::<E>(value.as_ref())
        .ok_or_else(|| serde::ser::Error::custom(LegacyValueErrorReason::Unsupported))?;
    serialize(&value, serializer)
}

pub(crate) fn deserialize_bound<'de, E: LegacyWireValue, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<crate::GuardedJsonString, D::Error> {
    let value = deserialize::<E, D>(deserializer)?;
    name(value)
        .map(crate::GuardedJsonString::from)
        .ok_or_else(|| de::Error::custom(LegacyValueErrorReason::Unsupported))
}

struct SchemaEnum<E>(E);
impl<E: LegacyWireValue> serde::Serialize for SchemaEnum<E> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize(&self.0, serializer)
    }
}

pub(crate) fn serialize_enum<E: LegacyWireValue + buffa::Enumeration, S: Serializer>(
    value: &buffa::EnumValue<E>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let value = value
        .as_known()
        .ok_or_else(|| serde::ser::Error::custom(LegacyValueErrorReason::Unsupported))?;
    serialize(&value, serializer)
}

pub(crate) fn serialize_enum_many<
    E: LegacyWireValue + buffa::Enumeration,
    S: Serializer,
    const LIMIT: usize,
>(
    values: &[buffa::EnumValue<E>],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq;
    if values.len() > LIMIT {
        return Err(serde::ser::Error::custom(
            LegacyValueErrorReason::ResourceLimit,
        ));
    }
    let mut sequence = serializer.serialize_seq(Some(values.len()))?;
    for value in values {
        let value = value
            .as_known()
            .ok_or_else(|| serde::ser::Error::custom(LegacyValueErrorReason::Unsupported))?;
        sequence.serialize_element(&SchemaEnum(value))?;
    }
    sequence.end()
}

pub(crate) fn serialize_many_bound<E: LegacyWireValue, S: Serializer, const LIMIT: usize>(
    values: &[crate::GuardedJsonString],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq;
    if values.len() > LIMIT {
        return Err(serde::ser::Error::custom(
            LegacyValueErrorReason::ResourceLimit,
        ));
    }
    let mut sequence = serializer.serialize_seq(Some(values.len()))?;
    for value in values {
        let value = parse::<E>(value.as_ref())
            .ok_or_else(|| serde::ser::Error::custom(LegacyValueErrorReason::Unsupported))?;
        sequence.serialize_element(&SchemaEnum(value))?;
    }
    sequence.end()
}

pub(crate) fn deserialize_many_bound<
    'de,
    E: LegacyWireValue,
    D: Deserializer<'de>,
    const LIMIT: usize,
>(
    deserializer: D,
) -> Result<buffa::sensitive::List<crate::GuardedJsonString>, D::Error> {
    struct Labels<E, const LIMIT: usize>(PhantomData<E>);
    struct Label<E>(PhantomData<E>);
    impl<'de, E: LegacyWireValue> DeserializeSeed<'de> for Label<E> {
        type Value = crate::GuardedJsonString;
        fn deserialize<A: Deserializer<'de>>(
            self,
            deserializer: A,
        ) -> Result<Self::Value, A::Error> {
            deserialize_bound::<E, A>(deserializer)
        }
    }
    impl<'de, E: LegacyWireValue, const LIMIT: usize> de::Visitor<'de> for Labels<E, LIMIT> {
        type Value = buffa::sensitive::List<crate::GuardedJsonString>;
        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a bounded collection of schema enum labels")
        }
        fn visit_seq<A: de::SeqAccess<'de>>(
            self,
            mut sequence: A,
        ) -> Result<Self::Value, A::Error> {
            if sequence.size_hint().is_some_and(|size| size > LIMIT) {
                return Err(de::Error::custom(LegacyValueErrorReason::ResourceLimit));
            }
            // Each element owns its cleanup before a later label can fail.
            let mut values = Vec::new();
            while let Some(value) = sequence.next_element_seed(Label::<E>(PhantomData))? {
                if values.len() >= LIMIT {
                    return Err(de::Error::custom(LegacyValueErrorReason::ResourceLimit));
                }
                values.push(value);
            }
            Ok(values.into())
        }
    }
    deserializer.deserialize_seq(Labels::<E, LIMIT>(PhantomData))
}

pub(crate) trait LegacyWireValue: Copy + Eq + 'static {
    const TYPE_NAME: &'static str;
    const NAMES: &'static [&'static str];
    const LABELS: &'static [(Self, &'static str, u32)];
}
pub(crate) fn parse<E: LegacyWireValue>(text: &str) -> Option<E> {
    E::LABELS
        .iter()
        .find(|(_, label, _)| *label == text)
        .map(|(value, _, _)| *value)
}
pub(crate) fn name<E: LegacyWireValue>(value: E) -> Option<&'static str> {
    E::LABELS
        .iter()
        .find(|(candidate, _, _)| *candidate == value)
        .map(|(_, label, _)| *label)
}
pub(crate) fn serialize<E: LegacyWireValue, S: Serializer>(
    value: &E,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let (_, label, index) = E::LABELS
        .iter()
        .find(|(candidate, _, _)| candidate == value)
        .ok_or_else(|| serde::ser::Error::custom(LegacyValueErrorReason::Unsupported))?;
    // Preserve unit-variant ordinals as well as JSON spelling. Serializing a
    // plain string would silently change non-self-describing Serde encodings.
    serializer.serialize_unit_variant(E::TYPE_NAME, *index, label)
}
pub(crate) fn deserialize<'de, E: LegacyWireValue, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<E, D::Error> {
    struct Variant<E>(PhantomData<E>);
    struct EnumVisitor<E>(PhantomData<E>);
    impl<'de, E: LegacyWireValue> DeserializeSeed<'de> for Variant<E> {
        type Value = E;
        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<E, D::Error> {
            deserializer.deserialize_identifier(self)
        }
    }
    impl<'de, E: LegacyWireValue> de::Visitor<'de> for Variant<E> {
        type Value = E;
        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a schema-defined legacy value")
        }
        fn visit_str<A: de::Error>(self, value: &str) -> Result<E, A> {
            parse(value).ok_or_else(|| A::custom(LegacyValueErrorReason::Unsupported))
        }
        fn visit_bytes<A: de::Error>(self, value: &[u8]) -> Result<E, A> {
            self.visit_str(
                core::str::from_utf8(value)
                    .map_err(|_| A::custom(LegacyValueErrorReason::Unsupported))?,
            )
        }
        fn visit_u64<A: de::Error>(self, index: u64) -> Result<E, A> {
            let index =
                u32::try_from(index).map_err(|_| A::custom(LegacyValueErrorReason::Unsupported))?;
            E::LABELS
                .iter()
                .find(|(_, _, candidate)| *candidate == index)
                .map(|(value, _, _)| *value)
                .ok_or_else(|| A::custom(LegacyValueErrorReason::Unsupported))
        }
    }
    impl<'de, E: LegacyWireValue> de::Visitor<'de> for EnumVisitor<E> {
        type Value = E;
        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a schema-defined legacy enum")
        }
        fn visit_enum<A: EnumAccess<'de>>(self, access: A) -> Result<E, A::Error> {
            let (value, variant) = access.variant_seed(Variant(PhantomData))?;
            variant.unit_variant()?;
            Ok(value)
        }
    }
    deserializer
        .deserialize_enum(E::TYPE_NAME, E::NAMES, EnumVisitor(PhantomData))
        .map_err(|_| de::Error::custom(LegacyValueErrorReason::Unsupported))
}

pub(crate) fn serialize_required<T: serde::Serialize, S: Serializer>(
    value: &Option<T>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    value
        .as_ref()
        .ok_or_else(|| serde::ser::Error::custom(LegacyValueErrorReason::Unsupported))?
        .serialize(serializer)
}
#[path = "generated/buffa/legacy_wire_labels.rs"]
mod generated_legacy_wire_labels;
