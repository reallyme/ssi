// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::cell::Cell;

use buffa::sensitive::Map;
use serde::de::{DeserializeSeed, Error, MapAccess, SeqAccess, Visitor};

use super::{
    VpProtoError, MAX_PRESENTATION_PROTO_JSON_COLLECTION_ITEMS, MAX_PRESENTATION_PROTO_JSON_NODES,
};

/// Limit collections before generated deserialization and reject duplicate JSON
/// map keys, including keys Buffa would otherwise replace in protobuf maps.
pub(super) fn validate_json(input: &str) -> Result<(), VpProtoError> {
    let budget = Budget::default();
    let mut decoder = serde_json::Deserializer::from_str(input);
    let result = JsonValue {
        budget: &budget,
        scope: Scope::Presentation,
    }
    .deserialize(&mut decoder)
    .and_then(|()| decoder.end());

    result.map_err(|_| {
        if budget.exhausted.get() {
            VpProtoError::JsonTooLarge
        } else {
            VpProtoError::JsonDeserialize
        }
    })
}

#[derive(Default)]
struct Budget {
    nodes: Cell<usize>,
    exhausted: Cell<bool>,
}

impl Budget {
    fn charge<E: Error>(&self, count: usize, limit: usize) -> Result<usize, E> {
        count
            .checked_add(1)
            .filter(|next| *next <= limit)
            .ok_or_else(|| {
                self.exhausted.set(true);
                E::custom("JSON resource limit exceeded")
            })
    }
}

#[derive(Clone, Copy)]
struct JsonValue<'a> {
    budget: &'a Budget,
    scope: Scope,
}

impl<'de> DeserializeSeed<'de> for JsonValue<'_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, decoder: D) -> Result<(), D::Error> {
        self.budget.nodes.set(
            self.budget
                .charge(self.budget.nodes.get(), MAX_PRESENTATION_PROTO_JSON_NODES)?,
        );
        match self.scope {
            Scope::DisclosureList => decoder.deserialize_seq(self),
            Scope::Other | Scope::NullableObject => decoder.deserialize_any(self),
            _ => decoder.deserialize_map(self),
        }
    }
}

impl<'de> Visitor<'de> for JsonValue<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("a bounded JSON value")
    }

    fn visit_bool<E: Error>(self, _: bool) -> Result<(), E> {
        self.accept_scalar()
    }

    fn visit_i64<E: Error>(self, _: i64) -> Result<(), E> {
        self.accept_scalar()
    }

    fn visit_u64<E: Error>(self, _: u64) -> Result<(), E> {
        self.accept_scalar()
    }

    fn visit_f64<E: Error>(self, _: f64) -> Result<(), E> {
        self.accept_scalar()
    }

    fn visit_str<E: Error>(self, _: &str) -> Result<(), E> {
        self.accept_scalar()
    }

    fn visit_unit<E: Error>(self) -> Result<(), E> {
        if self.scope == Scope::NullableObject {
            return Ok(());
        }
        self.accept_scalar()
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<(), A::Error> {
        let scope = match self.scope {
            Scope::Other => Scope::Other,
            Scope::DisclosureList => Scope::Disclosure,
            _ => return Err(A::Error::custom("expected a JSON object")),
        };
        let mut count = 0;
        while sequence
            .next_element_seed(Self { scope, ..self })?
            .is_some()
        {
            count = self
                .budget
                .charge(count, MAX_PRESENTATION_PROTO_JSON_COLLECTION_ITEMS)?;
        }
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut source: A) -> Result<(), A::Error> {
        let mut keys = Map::<String, bool>::default();
        let mut has_profile = false;
        while let Some(key) = source.next_key::<String>()? {
            // Map keys in proof inputs can themselves identify a person. Own the
            // key immediately so an early exit also clears the current key.
            let mut key = zeroize::Zeroizing::new(key);
            self.budget
                .charge(keys.len(), MAX_PRESENTATION_PROTO_JSON_COLLECTION_ITEMS)?;
            if keys.get(key.as_str()).is_some() {
                return Err(A::Error::custom("duplicate JSON object member"));
            }
            let scope = self.scope.child(key.as_str());
            has_profile |= self.scope == Scope::Zk && scope == Scope::ZkProfile;
            keys.insert(core::mem::take(&mut *key), true);
            source.next_value_seed(Self { scope, ..self })?;
        }
        if (self.scope == Scope::Presentation || has_profile) && keys.len() != 1 {
            return Err(A::Error::custom("expected one presentation alternative"));
        }
        Ok(())
    }
}

impl JsonValue<'_> {
    fn accept_scalar<E: Error>(self) -> Result<(), E> {
        if self.scope == Scope::Other {
            Ok(())
        } else {
            Err(E::custom("expected a JSON object or array"))
        }
    }
}

// The generated decoder owns field names, aliases, value types and unknown
// fields. These rules preserve the stricter presentation profile shapes where
// ProtoJSON or Serde would also accept null or positional message arrays.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Scope {
    Presentation,
    Zk,
    ZkProfile,
    Credential,
    Proof,
    DisclosureList,
    Disclosure,
    Object,
    NullableObject,
    Other,
}

impl Scope {
    fn child(self, field: &str) -> Self {
        match (self, field) {
            (Self::Presentation, "zk") => Self::Zk,
            (Self::Presentation, _) => Self::Object,
            (Self::Zk, "persona" | "commonRoot" | "common_root") => Self::ZkProfile,
            (Self::Zk, "credential") => Self::Credential,
            (Self::Zk, "zkProof" | "zk_proof") => Self::Proof,
            (Self::Zk, "qeaa") => Self::NullableObject,
            (Self::Zk | Self::ZkProfile, "freshness")
            | (Self::ZkProfile, "prepared")
            | (Self::Credential, "status")
            | (Self::Proof, "publicInputs" | "public_inputs")
            | (Self::Disclosure, "range" | "set") => Self::Object,
            (Self::Zk | Self::ZkProfile, "disclosures") => Self::DisclosureList,
            _ => Self::Other,
        }
    }
}
