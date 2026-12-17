// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::{BTreeMap, BTreeSet};

use reallyme_ssi_proto::generated::proto::identity::credential::disclosure::v1::{
    DisclosureConfiguration, IssueSdJwtWithDisclosureConfiguration, IssueTypedSdJwt,
    SdJwtVcTypeClaims,
};

use crate::{
    MAX_REQUESTED_SD_JWT_PATHS, MAX_REQUESTED_SD_JWT_PATH_COMPONENTS,
    MAX_REQUESTED_SD_JWT_PATH_NAME_BYTES,
};

use super::{
    encode_signed_jwt_with_signer_and_header_options, is_non_selectively_disclosable_claim,
    issue_with, pointer_child_path, DecoyPolicy, GuardedDigest, IssuanceSelection,
    IssuanceSettings, IssuedSdJwt, JsonOwner, Jwk, Map, SdJwtEnvelopeError, SdJwtIssuerType,
    SdJwtSaltSource, Signer, Value,
};

const MAX_CLAIMS_INPUT_BYTES: u64 = 1_048_576;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Selective,
    Always,
    Never,
}

struct Projection<'a> {
    declarations: BTreeMap<&'a str, Mode>,
    matched: BTreeSet<&'a str>,
    selectively_disclosable: BTreeSet<GuardedDigest>,
}

/// Issues an SD-JWT with an explicit disclosure rule for every supplied claim.
///
/// Paths are RFC 6901 pointers over the authored claims. Always-disclosed
/// subtrees appear in the signed payload, selectively disclosable subtrees
/// become disclosures, and never-disclosed subtrees are omitted. Removing
/// array entries compacts the authored array. Returned disclosure paths use
/// the resulting indices before decoy digests are inserted. The SD-JWT VC
/// registered claims retain their mandatory visibility.
///
/// # Errors
///
/// Rejects missing, overlapping, or unclassified claims before contacting the
/// signer. The operation also propagates issuance and signing failures.
pub fn issue_sd_jwt_with_disclosure_configuration(
    request: &IssueSdJwtWithDisclosureConfiguration,
    issuer_jwk: &Jwk,
    signer: &dyn Signer,
    issuer_type: SdJwtIssuerType,
    decoys: DecoyPolicy,
    salt_source: &mut impl SdJwtSaltSource,
) -> Result<IssuedSdJwt, SdJwtEnvelopeError> {
    issue_configured(
        request,
        None,
        issuer_jwk,
        signer,
        issuer_type,
        decoys,
        salt_source,
    )
}

/// Issue a configured credential whose type claims come from the signed projection.
///
/// # Errors
///
/// Rejects missing inputs, conflicting type declarations, invalid disclosure
/// policies and signing failures before returning a credential.
pub fn issue_typed_sd_jwt(
    request: &IssueTypedSdJwt,
    issuer_jwk: &Jwk,
    signer: &dyn Signer,
    issuer_type: SdJwtIssuerType,
    decoys: DecoyPolicy,
    salt_source: &mut impl SdJwtSaltSource,
) -> Result<IssuedSdJwt, SdJwtEnvelopeError> {
    let issuance = request
        .issuance
        .as_option()
        .ok_or(SdJwtEnvelopeError::InvalidIssuanceInput)?;
    let types = request
        .credential_types
        .as_option()
        .ok_or(SdJwtEnvelopeError::InvalidIssuanceInput)?;
    issue_configured(
        issuance,
        Some(types),
        issuer_jwk,
        signer,
        issuer_type,
        decoys,
        salt_source,
    )
}

fn issue_configured(
    request: &IssueSdJwtWithDisclosureConfiguration,
    types: Option<&SdJwtVcTypeClaims>,
    issuer_jwk: &Jwk,
    signer: &dyn Signer,
    issuer_type: SdJwtIssuerType,
    decoys: DecoyPolicy,
    salt_source: &mut impl SdJwtSaltSource,
) -> Result<IssuedSdJwt, SdJwtEnvelopeError> {
    let disclosure = request
        .disclosure
        .as_option()
        .ok_or(SdJwtEnvelopeError::InvalidIssuanceInput)?;
    let mut projection = Projection::from_configuration(disclosure)?;
    let limits = reallyme_codec::json::Limits::default().with_input_bytes(MAX_CLAIMS_INPUT_BYTES);
    let mut claims: JsonOwner =
        reallyme_codec::json::from_slice(request.claims_json.as_slice(), Some(&limits))
            .map_err(|_| SdJwtEnvelopeError::InvalidIssuanceInput)?;
    if let Some(types) = types {
        crate::validate_sd_jwt_vc_types(types)
            .map_err(|_| SdJwtEnvelopeError::InvalidIssuanceInput)?;
        let object = claims
            .as_object_mut()
            .ok_or(SdJwtEnvelopeError::InvalidIssuanceInput)?;
        // Even identical inputs would create two authorities for the signed
        // claim. A legacy map must never override the typed request.
        if object.contains_key("vct") || object.contains_key("aka_vcts") {
            return Err(SdJwtEnvelopeError::InvalidIssuanceInput);
        }
        let encoded = crate::sensitive::serialize_json(types)?;
        let mut projection =
            JsonOwner::parse(&encoded).map_err(|_| SdJwtEnvelopeError::InvalidIssuanceInput)?;
        let fields = projection
            .as_object_mut()
            .ok_or(SdJwtEnvelopeError::InvalidIssuanceInput)?;
        object.append(fields);
    }
    let root = claims
        .as_object()
        .ok_or(SdJwtEnvelopeError::InvalidIssuanceInput)?;
    let signed_claims = project_object(root, "", "", true, &mut projection)?;
    if projection.matched.len() != projection.declarations.len() {
        return Err(SdJwtEnvelopeError::DisclosurePathNotFound);
    }
    let settings = IssuanceSettings {
        selection: IssuanceSelection::Configured(&projection.selectively_disclosable),
        decoys,
        issuer_type,
    };
    issue_with(&signed_claims, settings, salt_source, |claims, header| {
        encode_signed_jwt_with_signer_and_header_options(claims, issuer_jwk, signer, header)
    })
}

impl<'a> Projection<'a> {
    fn from_configuration(
        configuration: &'a DisclosureConfiguration,
    ) -> Result<Self, SdJwtEnvelopeError> {
        let mut declarations = BTreeMap::new();
        for (paths, mode) in [
            (&configuration.selectively_disclosable, Mode::Selective),
            (&configuration.always_disclosed, Mode::Always),
            (&configuration.never_disclosed, Mode::Never),
        ] {
            if declarations
                .len()
                .checked_add(paths.len())
                .is_none_or(|len| len > MAX_REQUESTED_SD_JWT_PATHS)
            {
                return Err(SdJwtEnvelopeError::InvalidIssuanceInput);
            }
            for path in paths {
                let path: &str = path.as_ref();
                admit_path(path, mode)?;
                if declarations.insert(path, mode).is_some() {
                    return Err(SdJwtEnvelopeError::InvalidIssuanceInput);
                }
            }
        }
        // Every prefix denotes a whole subtree. Conflicting or redundant
        // classifications must fail instead of making signing depend on order.
        for path in declarations.keys() {
            if path.match_indices('/').skip(1).any(|(position, _)| {
                path.get(..position)
                    .is_some_and(|prefix| declarations.contains_key(prefix))
            }) {
                return Err(SdJwtEnvelopeError::InvalidIssuanceInput);
            }
        }
        Ok(Self {
            declarations,
            matched: BTreeSet::new(),
            selectively_disclosable: BTreeSet::new(),
        })
    }
}

fn admit_path(path: &str, mode: Mode) -> Result<(), SdJwtEnvelopeError> {
    let path = path
        .strip_prefix('/')
        .ok_or(SdJwtEnvelopeError::InvalidIssuanceInput)?;
    let mut tokens = path.split('/');
    let root = tokens
        .next()
        .ok_or(SdJwtEnvelopeError::InvalidIssuanceInput)?;
    if is_non_selectively_disclosable_claim(root)
        && (mode != Mode::Always || tokens.clone().next().is_some())
    {
        return Err(SdJwtEnvelopeError::NonSelectivelyDisclosableClaim);
    }
    for (depth, token) in core::iter::once(root).chain(tokens).enumerate() {
        if depth >= MAX_REQUESTED_SD_JWT_PATH_COMPONENTS
            || token.len() > MAX_REQUESTED_SD_JWT_PATH_NAME_BYTES
            || token
                .split('~')
                .skip(1)
                .any(|escape| !escape.starts_with(['0', '1']))
        {
            return Err(SdJwtEnvelopeError::InvalidIssuanceInput);
        }
    }
    Ok(())
}

fn project_object(
    object: &Map<String, Value>,
    input_path: &str,
    output_path: &str,
    root: bool,
    projection: &mut Projection<'_>,
) -> Result<JsonOwner, SdJwtEnvelopeError> {
    let mut result = JsonOwner::new(Value::Object(Map::new()));
    let output = result
        .as_object_mut()
        .ok_or(SdJwtEnvelopeError::InvalidIssuanceInput)?;
    for (key, node) in object {
        let from = pointer_child_path(input_path, key)?;
        let to = pointer_child_path(output_path, key)?;
        if root && is_non_selectively_disclosable_claim(key) {
            if let Some((&declared, _)) = projection.declarations.get_key_value(from.as_str()) {
                projection.matched.insert(declared);
            }
            output.insert(key.clone(), node.clone());
        } else if let Some(mut node) = project_node(node, &from, &to, projection)? {
            output.insert(key.clone(), node.take());
        }
    }
    Ok(result)
}

fn project_array(
    array: &[Value],
    input_path: &str,
    output_path: &str,
    projection: &mut Projection<'_>,
) -> Result<JsonOwner, SdJwtEnvelopeError> {
    let mut result = JsonOwner::new(Value::Array(Vec::with_capacity(array.len())));
    let output = result
        .as_array_mut()
        .ok_or(SdJwtEnvelopeError::InvalidIssuanceInput)?;
    for (index, node) in array.iter().enumerate() {
        let from = pointer_child_path(input_path, &index.to_string())?;
        let to = pointer_child_path(output_path, &output.len().to_string())?;
        if let Some(mut node) = project_node(node, &from, &to, projection)? {
            output.push(node.take());
        }
    }
    Ok(result)
}

fn project_node(
    node: &Value,
    input_path: &str,
    output_path: &str,
    projection: &mut Projection<'_>,
) -> Result<Option<JsonOwner>, SdJwtEnvelopeError> {
    if let Some((&declared, mode)) = projection.declarations.get_key_value(input_path) {
        projection.matched.insert(declared);
        return match mode {
            Mode::Selective => {
                projection
                    .selectively_disclosable
                    .insert(output_path.into());
                Ok(Some(JsonOwner::new(node.clone())))
            }
            Mode::Always => Ok(Some(JsonOwner::new(node.clone()))),
            Mode::Never => Ok(None),
        };
    }

    // Omit ancestors whose entire subtree is excluded. An empty value that
    // was authored explicitly still needs a disclosure classification.
    let branch = match node {
        Value::Object(object) if !object.is_empty() => {
            project_object(object, input_path, output_path, false, projection)?
        }
        Value::Array(array) if !array.is_empty() => {
            project_array(array, input_path, output_path, projection)?
        }
        _ => return Err(SdJwtEnvelopeError::DisclosurePathNotFound),
    };
    if branch.as_object().is_some_and(Map::is_empty) || branch.as_array().is_some_and(Vec::is_empty)
    {
        return Ok(None);
    }
    Ok(Some(branch))
}
