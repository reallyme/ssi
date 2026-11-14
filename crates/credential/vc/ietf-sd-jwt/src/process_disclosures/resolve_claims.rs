// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

struct Resolver<'a> {
    disclosures: &'a [DecodedDisclosure],
    digest_index: &'a BTreeMap<String, usize>,
    budget: Budget,
}

impl<'a> Resolver<'a> {
    fn lookup(&self, digest: &str) -> Option<&'a DisclosureContent> {
        let disclosures: &'a [DecodedDisclosure] = self.disclosures;
        self.digest_index
            .get(digest)
            .and_then(|index| disclosures.get(*index))
            .map(|disclosure| &disclosure.content)
    }

    fn resolve(
        &mut self,
        value: &Value,
        position: ValuePosition,
        depth: usize,
    ) -> Result<Value, IetfSdJwtVcError> {
        self.budget.visit(depth)?;
        match value {
            Value::Object(object) => self.resolve_object(object, position, depth),
            Value::Array(array) => self.resolve_array(array, depth),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => Ok(value.clone()),
        }
    }

    // Resolve child subtrees through the same traversal while keeping the
    // current object's digest lookup and insertion local to this step.
    fn resolve_object(
        &mut self,
        object: &Map<String, Value>,
        position: ValuePosition,
        depth: usize,
    ) -> Result<Value, IetfSdJwtVcError> {
        let child_depth = next_depth(depth)?;
        let mut resolved = Map::new();
        for (key, child) in object {
            if key == SD_CLAIM_NAME || key == SD_ALG_CLAIM_NAME {
                continue;
            }
            let child = self.resolve(child, ValuePosition::Nested, child_depth)?;
            resolved.insert(key.clone(), child);
        }

        let digests = match object.get(SD_CLAIM_NAME) {
            Some(Value::Array(digests)) => digests.as_slice(),
            Some(_) => return Err(IetfSdJwtVcError::InvalidSdClaim),
            None => &[],
        };
        for digest in digests {
            let digest = digest.as_str().ok_or(IetfSdJwtVcError::InvalidSdClaim)?;
            match self.lookup(digest) {
                Some(DisclosureContent::ObjectProperty { name, value }) => {
                    validate_disclosed_claim_name(position, name, |name| resolved.contains_key(name))?;
                    let name = name.clone();
                    let value = resolve_disclosed_child(depth, |child_depth| {
                        self.resolve(value, ValuePosition::Nested, child_depth)
                    })?;
                    resolved.insert(name, value);
                }
                Some(DisclosureContent::ArrayElement { .. }) => {
                    return Err(IetfSdJwtVcError::InvalidDisclosure);
                }
                None => {}
            }
        }
        Ok(Value::Object(resolved))
    }

    fn resolve_array(
        &mut self,
        array: &[Value],
        depth: usize,
    ) -> Result<Value, IetfSdJwtVcError> {
        let child_depth = next_depth(depth)?;
        let mut resolved = Vec::with_capacity(array.len());
        for item in array {
            match select_array_value(item, |digest| self.lookup(digest))? {
                ArrayValue::Visible(value) => {
                    resolved.push(self.resolve(value, ValuePosition::ArrayElement, child_depth)?);
                }
                ArrayValue::Disclosed(value) => {
                    resolved.push(resolve_disclosed_child(depth, |child_depth| {
                        self.resolve(value, ValuePosition::Nested, child_depth)
                    })?);
                }
                ArrayValue::Hidden => {}
            }
        }
        Ok(Value::Array(resolved))
    }
}

fn resolve_disclosed_child<T>(
    parent_depth: usize,
    resolve: impl FnOnce(usize) -> Result<T, IetfSdJwtVcError>,
) -> Result<T, IetfSdJwtVcError> {
    // The selected value occupies its authenticated parent's child slot.
    resolve(next_depth(parent_depth)?)
}

fn validate_disclosed_claim_name(
    position: ValuePosition,
    name: &str,
    contains: impl FnOnce(&str) -> bool,
) -> Result<(), IetfSdJwtVcError> {
    if position == ValuePosition::Root && is_non_selectively_disclosable_claim(name) {
        return Err(IetfSdJwtVcError::ReservedClaimKey);
    }
    if contains(name) {
        return Err(IetfSdJwtVcError::DuplicateClaimKey);
    }
    Ok(())
}

enum ArrayValue<'a> {
    Visible(&'a Value),
    Disclosed(&'a Value),
    Hidden,
}

fn select_array_value<'a>(
    item: &'a Value,
    lookup: impl FnOnce(&str) -> Option<&'a DisclosureContent>,
) -> Result<ArrayValue<'a>, IetfSdJwtVcError> {
    let digest = if let Some(object) = item.as_object().filter(|object| is_array_placeholder(object)) {
        Some(
            object
                .get(ARRAY_DIGEST_CLAIM_NAME)
                .and_then(Value::as_str)
                .ok_or(IetfSdJwtVcError::InvalidSdClaim)?,
        )
    } else {
        None
    };
    select_array_slot(item, digest, lookup)
}

fn select_array_slot<'a>(
    item: &'a Value,
    digest: Option<&str>,
    lookup: impl FnOnce(&str) -> Option<&'a DisclosureContent>,
) -> Result<ArrayValue<'a>, IetfSdJwtVcError> {
    match digest {
        Some(digest) => select_disclosure_value(lookup(digest)),
        None => Ok(ArrayValue::Visible(item)),
    }
}

fn select_disclosure_value(
    disclosure: Option<&DisclosureContent>,
) -> Result<ArrayValue<'_>, IetfSdJwtVcError> {
    match disclosure {
        Some(DisclosureContent::ArrayElement { value }) => Ok(ArrayValue::Disclosed(value)),
        Some(DisclosureContent::ObjectProperty { .. }) => Err(IetfSdJwtVcError::InvalidDisclosure),
        None => Ok(ArrayValue::Hidden),
    }
}
