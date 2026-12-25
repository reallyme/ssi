// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shape validation and borrowed lookup on the generated JSON graph.

use crate::generated::json::{__buffa::oneof::json_value::Kind, JsonObject, JsonValue};

include!("generated/json_deserializer_methods_api.rs");

impl JsonValue {
    fn is_well_formed_impl(&self, max_depth: u8, max_nodes: usize) -> bool {
        // A protobuf caller can construct states a JSON parser never emits.
        // Limit recursion independently of any caller-supplied resource budget.
        const MAX_DEPTH: u8 = 64;
        let mut remaining = max_nodes;
        self.check_shape(max_depth.min(MAX_DEPTH), &mut remaining)
    }

    fn check_shape(&self, depth: u8, remaining: &mut usize) -> bool {
        let Some(next) = remaining.checked_sub(1) else {
            return false;
        };
        *remaining = next;
        match &self.kind {
            Some(
                Kind::StringValue(_)
                | Kind::BooleanValue(_)
                | Kind::NullValue(true)
                | Kind::SignedValue(_)
                | Kind::UnsignedValue(_),
            ) => true,
            Some(Kind::RealValue(n)) => n.is_finite(),
            Some(Kind::ArrayValue(array)) => {
                let Some(next_depth) = depth.checked_sub(1) else {
                    return false;
                };
                array.values.len() <= *remaining
                    && array
                        .values
                        .iter()
                        .all(|v| v.check_shape(next_depth, remaining))
            }
            Some(Kind::ObjectValue(object)) => {
                let Some(next_depth) = depth.checked_sub(1) else {
                    return false;
                };
                if object.members.len() > *remaining {
                    return false;
                }
                let mut names = std::collections::BTreeSet::<&str>::new();
                object.members.iter().all(|member| {
                    names.insert(member.name.as_ref())
                        && member
                            .value
                            .as_option()
                            .is_some_and(|child| child.check_shape(next_depth, remaining))
                })
            }
            None | Some(Kind::NullValue(false)) => false,
        }
    }

    fn get_impl(&self, name: &str) -> Option<&Self> {
        self.as_object()?.get(name)
    }

    fn as_object_impl(&self) -> Option<&JsonObject> {
        match self.kind.as_ref()? {
            Kind::ObjectValue(object) => Some(object),
            _ => None,
        }
    }

    fn as_str_impl(&self) -> Option<&str> {
        match &self.kind {
            Some(Kind::StringValue(value)) => Some(value.as_ref()),
            _ => None,
        }
    }

    fn as_u64_impl(&self) -> Option<u64> {
        match &self.kind {
            Some(Kind::UnsignedValue(value)) => Some(*value),
            Some(Kind::SignedValue(value)) => u64::try_from(*value).ok(),
            _ => None,
        }
    }

    fn as_array_impl(&self) -> Option<&[Self]> {
        match &self.kind {
            Some(Kind::ArrayValue(value)) => Some(&value.values),
            _ => None,
        }
    }
}

impl JsonObject {
    // Protobuf callers can bypass the JSON visitor. Never let two callers
    // select different values for the same name in an ambiguous object.
    pub(crate) fn unique_index(&self, name: &str) -> Option<usize> {
        let mut matches = self
            .members
            .iter()
            .enumerate()
            .filter(|(_, member)| member.name.as_str() == name);
        let (index, _) = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some(index)
    }

    fn get_impl(&self, name: &str) -> Option<&JsonValue> {
        self.members
            .get(self.unique_index(name)?)?
            .value
            .as_option()
    }
}
