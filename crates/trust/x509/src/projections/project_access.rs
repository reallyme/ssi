// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::project_extensions::general_name;
use super::project_name::Budget;
use super::read_der::{finish, invalid, oid, one, require, take, validate_tree_with_budget};
use super::{
    AccessDescriptionProjection, Asn1Class, AuthorityInformationAccessProjection, ProjectionError,
    ProjectionErrorReason, MAX_PROJECTION_ACCESS_DESCRIPTIONS,
};

pub(super) fn authority_information_access<'a>(
    der: &'a [u8],
    critical: bool,
    budget: &mut Budget,
) -> Result<AuthorityInformationAccessProjection<'a>, ProjectionError> {
    validate_tree_with_budget(der, &mut budget.der_elements)?;
    let encoded = one(der)?;
    require(&encoded, Asn1Class::Universal, 16, true)?;
    if encoded.content().is_empty() {
        return Err(invalid());
    }
    let mut content = encoded.content;
    let mut descriptions = Vec::new();
    while !content.is_empty() {
        if descriptions.len() >= MAX_PROJECTION_ACCESS_DESCRIPTIONS {
            return Err(ProjectionErrorReason::TooManyAccessDescriptions.into());
        }
        let descriptor = take(&mut content)?;
        require(&descriptor, Asn1Class::Universal, 16, true)?;
        let mut fields = descriptor.content;
        let method = take(&mut fields)?;
        require(&method, Asn1Class::Universal, 6, false)?;
        oid(method.content)?;
        let location = take(&mut fields)?;
        finish(fields)?;
        // AIA locations share validation and budgets with SAN, IAN and CRL
        // names. Selecting only URI locations would conceal profile violations.
        let location = general_name(location, budget)?;
        descriptions.push(AccessDescriptionProjection {
            encoded: descriptor,
            method,
            location,
        });
    }
    Ok(AuthorityInformationAccessProjection {
        encoded,
        critical,
        descriptions,
    })
}
