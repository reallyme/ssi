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
        value: &LegacyJsonValue,
        position: ValuePosition,
        depth: usize,
    ) -> Result<LegacyJsonValue, IetfSdJwtVcError> {
        self.budget.visit(depth)?;
        match (value.as_object(), value.as_array()) {
            (Some(object), _) => self.resolve_object(object, position, depth),
            (_, Some(array)) => self.resolve_array(array, depth),
            _ => Ok(value.clone()),
        }
    }

    // Resolve child subtrees through the same traversal while keeping the
    // current object's digest lookup and insertion local to this step.
    fn resolve_object(
        &mut self,
        object: &LegacyJsonObject,
        position: ValuePosition,
        depth: usize,
    ) -> Result<LegacyJsonValue, IetfSdJwtVcError> {
        let child_depth = next_depth(depth)?;
        let mut resolved = LegacyJsonObject::default();
        let mut names = BTreeSet::new();
        for (key, child) in object.entries() {
            if key == SD_CLAIM_NAME || key == SD_ALG_CLAIM_NAME {
                continue;
            }
            let child = self.resolve(child, ValuePosition::Nested, child_depth)?;
            names.insert(key.as_str());
            resolved.members.push(
                LegacyJsonMember::default()
                    .with_name(key.clone())
                    .with_value(child),
            );
        }

        let digests = match object.get(SD_CLAIM_NAME) {
            Some(value) => value.as_array().ok_or(IetfSdJwtVcError::InvalidSdClaim)?,
            None => &[],
        };
        for digest in digests {
            let digest = digest.as_str().ok_or(IetfSdJwtVcError::InvalidSdClaim)?;
            match self.lookup(digest) {
                Some(DisclosureContent::ObjectProperty { name, value }) => {
                    validate_disclosed_claim_name(position, name, |name| names.contains(name))?;
                    let value = resolve_disclosed_child(depth, |child_depth| {
                        self.resolve(value, ValuePosition::Nested, child_depth)
                    })?;
                    names.insert(name.as_str());
                    resolved.members.push(
                        LegacyJsonMember::default()
                            .with_name(name.clone())
                            .with_value(value),
                    );
                }
                Some(DisclosureContent::ArrayElement { .. }) => {
                    return Err(IetfSdJwtVcError::InvalidDisclosure);
                }
                None => {}
            }
        }
        Ok(LegacyJsonValue::default().with_kind(JsonKind::ObjectValue(Box::new(resolved))))
    }

    fn resolve_array(
        &mut self,
        array: &[LegacyJsonValue],
        depth: usize,
    ) -> Result<LegacyJsonValue, IetfSdJwtVcError> {
        let child_depth = next_depth(depth)?;
        let mut resolved = LegacyJsonArray::default();
        for item in array {
            match select_array_value(item, |digest| self.lookup(digest))? {
                ArrayValue::Visible(value) => {
                    resolved.values.push(self.resolve(
                        value,
                        ValuePosition::ArrayElement,
                        child_depth,
                    )?);
                }
                ArrayValue::Disclosed(value) => {
                    resolved
                        .values
                        .push(resolve_disclosed_child(depth, |child_depth| {
                            self.resolve(value, ValuePosition::Nested, child_depth)
                        })?);
                }
                ArrayValue::Hidden => {}
            }
        }
        Ok(LegacyJsonValue::default().with_kind(JsonKind::ArrayValue(Box::new(resolved))))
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
    Visible(&'a LegacyJsonValue),
    Disclosed(&'a LegacyJsonValue),
    Hidden,
}

fn select_array_value<'a>(
    item: &'a LegacyJsonValue,
    lookup: impl FnOnce(&str) -> Option<&'a DisclosureContent>,
) -> Result<ArrayValue<'a>, IetfSdJwtVcError> {
    let digest = if let Some(object) = item
        .as_object()
        .filter(|object| is_array_placeholder(object))
    {
        Some(
            object
                .get(ARRAY_DIGEST_CLAIM_NAME)
                .and_then(LegacyJsonValue::as_str)
                .ok_or(IetfSdJwtVcError::InvalidSdClaim)?,
        )
    } else {
        None
    };
    select_array_slot(item, digest, lookup)
}

fn select_array_slot<'a>(
    item: &'a LegacyJsonValue,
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
