// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shape validation and borrowed lookup on the generated JSON graph.

use crate::generated::json::{__buffa::oneof::json_value::Kind, JsonObject, JsonValue};
use crate::json_codec::{Budget, MAX_DEPTH};

include!("generated/json_deserializer_methods_api.rs");

impl JsonValue {
    fn is_well_formed_impl(&self, max_depth: u8, max_nodes: usize) -> bool {
        self.check_shape(max_depth.min(MAX_DEPTH), &mut Budget::new(max_nodes))
    }

    fn check_shape(&self, depth: u8, budget: &mut Budget) -> bool {
        if budget.charge_node().is_err() {
            return false;
        }
        match &self.kind {
            Some(Kind::StringValue(text)) => budget.charge_text(text.as_str()).is_ok(),
            Some(
                Kind::BooleanValue(_)
                | Kind::NullValue(true)
                | Kind::SignedValue(_)
                | Kind::UnsignedValue(_),
            ) => true,
            Some(Kind::RealValue(n)) => n.is_finite(),
            Some(Kind::ArrayValue(array)) => {
                let Some(next_depth) = depth.checked_sub(1) else {
                    return false;
                };
                budget.container(array.values.len()).is_ok()
                    && array
                        .values
                        .iter()
                        .all(|v| v.check_shape(next_depth, budget))
            }
            Some(Kind::ObjectValue(object)) => {
                let Some(next_depth) = depth.checked_sub(1) else {
                    return false;
                };
                if budget.container(object.members.len()).is_err() {
                    return false;
                }
                let mut names = std::collections::BTreeSet::<&str>::new();
                object.members.iter().all(|member| {
                    // Bound key comparisons before inspecting duplicate names.
                    budget.charge_text(member.name.as_str()).is_ok()
                        && names.insert(member.name.as_ref())
                        && member
                            .value
                            .as_option()
                            .is_some_and(|child| child.check_shape(next_depth, budget))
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
