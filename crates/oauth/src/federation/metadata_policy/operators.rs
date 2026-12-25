// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_json::{LegacyJsonObject, LegacyJsonValue as Value};
use zeroize::Zeroizing;

use super::{Json, PolicyResult, Reason, MAX_POLICY_MEMBERS};

#[derive(Default)]
pub(super) struct Operators<'a> {
    value: Option<&'a Value>,
    add: Option<Vec<&'a str>>,
    default: Option<&'a Value>,
    one_of: Option<Vec<&'a str>>,
    subset_of: Option<Vec<&'a str>>,
    superset_of: Option<Vec<&'a str>>,
    essential: bool,
}

impl<'a> Operators<'a> {
    pub(super) fn is_standard(name: &str) -> bool {
        matches!(
            name,
            "value" | "add" | "default" | "one_of" | "subset_of" | "superset_of" | "essential"
        )
    }

    pub(super) fn parse(document: &'a LegacyJsonObject, scope: bool) -> PolicyResult<Self> {
        let mut result = Self::default();
        for (name, value) in document.entries() {
            match name.as_str() {
                "value" if value.is_null() || scalar_or_array(value) => result.value = Some(value),
                "default" if scalar_or_array(value) => result.default = Some(value),
                "add" => result.add = Some(read_strings(value)?),
                "one_of" => result.one_of = Some(read_strings(value)?),
                "subset_of" => result.subset_of = Some(read_strings(value)?),
                "superset_of" => result.superset_of = Some(read_strings(value)?),
                "essential" => {
                    result.essential = value.as_bool().ok_or(Reason::InvalidOperatorValue)?
                }
                unknown if Self::is_standard(unknown) => {
                    return Err(Reason::InvalidOperatorValue.into())
                }
                // Unsupported extension operators are ignored unless declared
                // critical. The caller checks all critical declarations first.
                _ => {}
            }
        }
        if scope {
            result.validate_scope_operators()?;
        }
        result.validate_combinations()?;
        Ok(result)
    }

    pub(super) fn merge(&mut self, next: Self) -> PolicyResult<()> {
        merge_equal(&mut self.value, next.value)?;
        merge_equal(&mut self.default, next.default)?;
        merge_set(&mut self.add, next.add, SetMerge::Union)?;
        merge_set(&mut self.one_of, next.one_of, SetMerge::Intersection)?;
        merge_set(&mut self.subset_of, next.subset_of, SetMerge::Intersection)?;
        merge_set(&mut self.superset_of, next.superset_of, SetMerge::Union)?;
        self.essential |= next.essential;
        self.validate_combinations()
    }

    fn validate_combinations(&self) -> PolicyResult<()> {
        let array_operator =
            self.add.is_some() || self.subset_of.is_some() || self.superset_of.is_some();
        if let Some(choices) = &self.one_of {
            if choices.is_empty()
                || array_operator
                || self.value.is_some_and(|value| {
                    !value.as_str().is_some_and(|text| choices.contains(&text))
                })
            {
                return Err(Reason::ConflictingPolicy.into());
            }
        }
        if let Some(value) = self.value {
            if value.is_null() && (self.default.is_some() || self.essential) {
                return Err(Reason::ConflictingPolicy.into());
            }
            if array_operator {
                let assigned = read_strings(value).map_err(|_| Reason::ConflictingPolicy)?;
                if self
                    .add
                    .as_ref()
                    .is_some_and(|added| !contains_all(&assigned, added))
                    || self
                        .subset_of
                        .as_ref()
                        .is_some_and(|allowed| !contains_all(allowed, &assigned))
                    || self
                        .superset_of
                        .as_ref()
                        .is_some_and(|required| !contains_all(&assigned, required))
                {
                    return Err(Reason::ConflictingPolicy.into());
                }
            }
        }
        if let Some(allowed) = &self.subset_of {
            if self
                .add
                .as_ref()
                .is_some_and(|added| !contains_all(allowed, added))
                || self
                    .superset_of
                    .as_ref()
                    .is_some_and(|required| !contains_all(allowed, required))
            {
                return Err(Reason::ConflictingPolicy.into());
            }
        }
        Ok(())
    }

    fn validate_scope_operators(&self) -> PolicyResult<()> {
        if self.one_of.is_some() {
            return Err(Reason::InvalidOperatorValue.into());
        }
        for assigned in self
            .value
            .into_iter()
            .chain(self.default)
            .filter(|value| !value.is_null())
        {
            if !read_strings(assigned)?.into_iter().all(valid_scope_token) {
                return Err(Reason::InvalidOperatorValue.into());
            }
        }
        for values in [&self.add, &self.subset_of, &self.superset_of]
            .into_iter()
            .flatten()
        {
            if !values.iter().all(|token| valid_scope_token(token)) {
                return Err(Reason::InvalidOperatorValue.into());
            }
        }
        Ok(())
    }

    pub(super) fn apply(self, input: Option<Json>, scope: bool) -> PolicyResult<Option<Json>> {
        if self.value.is_none()
            && self.add.is_none()
            && self.default.is_none()
            && self.one_of.is_none()
            && self.subset_of.is_none()
            && self.superset_of.is_none()
        {
            return if self.essential && input.is_none() {
                Err(Reason::PolicyNotSatisfied.into())
            } else {
                Ok(input)
            };
        }
        let mut parameter = if scope { decode_scope(input)? } else { input };

        if let Some(assigned) = self.value {
            if parameter
                .as_ref()
                .is_some_and(|previous| !scalar_or_array(&previous.0))
            {
                return Err(Reason::PolicyNotSatisfied.into());
            }
            parameter = (!assigned.is_null()).then(|| Json(assigned.clone()));
        }
        if let Some(added) = &self.add {
            let mut updated = match parameter {
                None => Json(Value::from(Vec::<Value>::new())),
                Some(current) => current,
            };
            let values = string_array_mut(&mut updated)?;
            for item in added {
                if !values.iter().any(|value| value.as_str() == Some(item)) {
                    if values.len() == MAX_POLICY_MEMBERS {
                        return Err(Reason::ResourceLimit.into());
                    }
                    values.push(Value::from((*item).to_owned()));
                }
            }
            parameter = Some(updated);
        }
        if let Some(default) = self.default {
            match &parameter {
                Some(value) if !scalar_or_array(&value.0) => {
                    return Err(Reason::PolicyNotSatisfied.into())
                }
                None => parameter = Some(Json(default.clone())),
                Some(_) => {}
            }
        }
        let Some(mut result) = parameter else {
            return if self.essential {
                Err(Reason::PolicyNotSatisfied.into())
            } else {
                Ok(None)
            };
        };

        if self.one_of.as_ref().is_some_and(|choices| {
            !result
                .0
                .as_str()
                .is_some_and(|text| choices.contains(&text))
        }) {
            return Err(Reason::PolicyNotSatisfied.into());
        }
        if let Some(allowed) = &self.subset_of {
            // Rebuild the guarded list in order. Rejected entries wipe on drop.
            let values = string_array_mut(&mut result)?;
            *values = core::mem::take(values)
                .into_iter()
                .filter(|value| value.as_str().is_some_and(|text| allowed.contains(&text)))
                .collect();
        }
        if let Some(required) = &self.superset_of {
            let actual = read_strings(&result.0).map_err(|_| Reason::PolicyNotSatisfied)?;
            if !contains_all(&actual, required) {
                return Err(Reason::PolicyNotSatisfied.into());
            }
        }
        if scope {
            result = encode_scope(&result.0)?;
        }
        Ok(Some(result))
    }
}

fn scalar_or_array(value: &Value) -> bool {
    value.is_string() || value.is_array() || value.as_bool().is_some() || value.as_f64().is_some()
}

fn read_strings(value: &Value) -> PolicyResult<Vec<&str>> {
    let items = value.as_array().ok_or(Reason::InvalidOperatorValue)?;
    let mut result = Vec::new();
    for item in items {
        let text = item.as_str().ok_or(Reason::InvalidOperatorValue)?;
        if !result.contains(&text) {
            result.push(text);
        }
    }
    Ok(result)
}

fn string_array_mut(value: &mut Json) -> PolicyResult<&mut buffa::sensitive::List<Value>> {
    let values = value.0.as_array_mut().ok_or(Reason::PolicyNotSatisfied)?;
    if !values.iter().all(Value::is_string) {
        return Err(Reason::PolicyNotSatisfied.into());
    }
    Ok(values)
}

fn contains_all(values: &[&str], required: &[&str]) -> bool {
    required.iter().all(|value| values.contains(value))
}

fn merge_equal<'a>(
    current: &mut Option<&'a Value>,
    incoming: Option<&'a Value>,
) -> PolicyResult<()> {
    if let Some(incoming) = incoming {
        if current.is_some_and(|value| value != incoming) {
            return Err(Reason::ConflictingPolicy.into());
        }
        *current = Some(incoming);
    }
    Ok(())
}

enum SetMerge {
    Union,
    Intersection,
}

fn merge_set<'a>(
    current: &mut Option<Vec<&'a str>>,
    incoming: Option<Vec<&'a str>>,
    operation: SetMerge,
) -> PolicyResult<()> {
    let Some(incoming) = incoming else {
        return Ok(());
    };
    let Some(current) = current else {
        *current = Some(incoming);
        return Ok(());
    };
    match operation {
        SetMerge::Union => {
            for value in incoming {
                if !current.contains(&value) {
                    if current.len() == MAX_POLICY_MEMBERS {
                        return Err(Reason::ResourceLimit.into());
                    }
                    current.push(value);
                }
            }
        }
        SetMerge::Intersection => current.retain(|value| incoming.contains(value)),
    }
    Ok(())
}

fn decode_scope(input: Option<Json>) -> PolicyResult<Option<Json>> {
    let Some(input) = input else {
        return Ok(None);
    };
    let scope = input.0.as_str().ok_or(Reason::PolicyNotSatisfied)?;
    let mut items = Json(Value::from(Vec::<Value>::new()));
    let array = string_array_mut(&mut items)?;
    for part in scope.split(' ') {
        if !valid_scope_token(part) {
            return Err(Reason::PolicyNotSatisfied.into());
        }
        if array.len() == MAX_POLICY_MEMBERS {
            return Err(Reason::ResourceLimit.into());
        }
        array.push(Value::from(part.to_owned()));
    }
    Ok(Some(items))
}

fn encode_scope(value: &Value) -> PolicyResult<Json> {
    let items = value.as_array().ok_or(Reason::PolicyNotSatisfied)?;
    let mut length = items.len().saturating_sub(1);
    for item in items {
        let token = item
            .as_str()
            .filter(|token| valid_scope_token(token))
            .ok_or(Reason::PolicyNotSatisfied)?;
        length = length
            .checked_add(token.len())
            .ok_or(Reason::ResourceLimit)?;
    }
    if length > crate::validation::MAX_JSON_BYTES {
        return Err(Reason::ResourceLimit.into());
    }
    let mut scope = Zeroizing::new(String::new());
    scope
        .try_reserve_exact(length)
        .map_err(|_| Reason::ResourceLimit)?;
    for (index, token) in items.iter().enumerate() {
        if index != 0 {
            scope.push(' ');
        }
        scope.push_str(token.as_str().ok_or(Reason::PolicyNotSatisfied)?);
    }
    Ok(Json(Value::from(core::mem::take(&mut *scope))))
}

fn valid_scope_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|byte| matches!(byte, 0x21 | 0x23..=0x5B | 0x5D..=0x7E))
}
