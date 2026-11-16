// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;

use buffa::sensitive::List;
use serde::de::{SeqAccess, Visitor};
use serde::{Deserializer, Serialize, Serializer};

use crate::GuardedJsonString;

pub(crate) fn serialize<S: Serializer>(
    audience: &[GuardedJsonString],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match audience {
        [only] => only.serialize(serializer),
        values => values.serialize(serializer),
    }
}

pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<List<GuardedJsonString>, D::Error> {
    // Decoding an untagged enum first buffers its contents in ordinary Serde
    // strings. Admit each audience directly into its wiping owner instead.
    struct AudienceVisitor;

    impl<'de> Visitor<'de> for AudienceVisitor {
        type Value = List<GuardedJsonString>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an audience string or an array of strings")
        }

        fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
            Ok(vec![value.to_owned().into()].into())
        }

        fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
            Ok(vec![value.into()].into())
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Self::Value, A::Error> {
            let mut values = List::default();
            while let Some(value) = sequence.next_element::<GuardedJsonString>()? {
                values.push(value);
            }
            Ok(values)
        }
    }

    deserializer.deserialize_any(AudienceVisitor)
}
