// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded RFC 9901 disclosure processing shared by every SD-JWT verifier in
//! this crate.
//!
//! Processing follows RFC 9901 §7.1: every digest must be unique across the
//! issuer payload and all disclosures, each disclosure must be referenced
//! exactly once by a digest of the matching kind, `_sd_alg` may appear only
//! at the payload root, and `...` may appear only as an array-element
//! placeholder. Recursion depth and visited node counts are bounded so hostile
//! nesting fails closed with a typed error instead of exhausting the stack.

use std::collections::{BTreeMap, BTreeSet};

use codec_base64url::base64url_to_bytes;
use reallyme_ssi_proto::generated::legacy_json::{
    __buffa::oneof::legacy_json_value::Kind as JsonKind, LegacyJsonArray, LegacyJsonMember,
    LegacyJsonObject, LegacyJsonValue,
};

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::IetfSdJwtVcError;
use crate::issue::parse_sd_alg;
use crate::registered_claims::{is_non_selectively_disclosable_claim, SD_JWT_STRUCTURAL_CLAIMS};
use crate::sensitive::{
    zeroize_json_value, MAX_SD_JWT_DISCLOSURES, MAX_SD_JWT_DISCLOSURE_BYTES, MAX_SD_JWT_JSON_DEPTH,
    MAX_SD_JWT_JSON_NODES,
};

const SD_CLAIM_NAME: &str = "_sd";
const SD_ALG_CLAIM_NAME: &str = "_sd_alg";
const ARRAY_DIGEST_CLAIM_NAME: &str = "...";
const OBJECT_DISCLOSURE_ELEMENTS: usize = 3;
const ARRAY_DISCLOSURE_ELEMENTS: usize = 2;
/// Upper bound on the salt string carried by one disclosure.
const MAX_DISCLOSURE_SALT_BYTES: usize = 256;

pub(crate) mod digest_queue_tests;
#[cfg(kani)]
mod reconstruction_proof_tests;
mod resolve_disclosure_dependencies;
#[cfg(kani)]
mod traversal_proof_tests;

use resolve_disclosure_dependencies::resolve_disclosure_dependencies;

/// Content of one decoded disclosure.
pub(crate) enum DisclosureContent {
    ObjectProperty {
        name: String,
        value: LegacyJsonValue,
    },
    ArrayElement {
        value: LegacyJsonValue,
    },
}

impl Zeroize for DisclosureContent {
    fn zeroize(&mut self) {
        match self {
            Self::ObjectProperty { name, value } => {
                name.zeroize();
                zeroize_json_value(value);
            }
            Self::ArrayElement { value } => zeroize_json_value(value),
        }
    }
}

impl Drop for DisclosureContent {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DisclosureContent {}

/// One authenticated disclosure, kept in original serialization order.
pub(crate) struct DecodedDisclosure {
    pub(crate) salt: String,
    pub(crate) content: DisclosureContent,
}

impl DecodedDisclosure {
    /// Rebuild the disclosure JSON array without re-reading the encoded form.
    pub(crate) fn to_json_array(&self) -> LegacyJsonValue {
        match &self.content {
            DisclosureContent::ObjectProperty { name, value } => LegacyJsonValue::from(vec![
                LegacyJsonValue::from(self.salt.clone()),
                LegacyJsonValue::from(name.clone()),
                value.clone(),
            ]),
            DisclosureContent::ArrayElement { value } => LegacyJsonValue::from(vec![
                LegacyJsonValue::from(self.salt.clone()),
                value.clone(),
            ]),
        }
    }
}

impl Zeroize for DecodedDisclosure {
    fn zeroize(&mut self) {
        self.salt.zeroize();
        self.content.zeroize();
    }
}

impl Drop for DecodedDisclosure {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DecodedDisclosure {}

/// Resolved payload together with the disclosures that produced it.
pub(crate) struct ProcessedSdJwt {
    pub(crate) resolved: LegacyJsonValue,
    pub(crate) disclosures: Vec<DecodedDisclosure>,
}

impl Zeroize for ProcessedSdJwt {
    fn zeroize(&mut self) {
        zeroize_json_value(&mut self.resolved);
        for disclosure in &mut self.disclosures {
            disclosure.zeroize();
        }
        self.disclosures.clear();
    }
}

impl Drop for ProcessedSdJwt {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ProcessedSdJwt {}

/// Structural position of a JSON value inside an SD-JWT payload.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ValuePosition {
    Root,
    ArrayElement,
    Nested,
}

/// Shared depth and node budget for one processing run.
struct Budget {
    nodes: usize,
}

impl Budget {
    fn visit(&mut self, depth: usize) -> Result<(), IetfSdJwtVcError> {
        if depth > MAX_SD_JWT_JSON_DEPTH {
            return Err(IetfSdJwtVcError::ProcessingLimitExceeded);
        }
        self.nodes = self
            .nodes
            .checked_add(1)
            .ok_or(IetfSdJwtVcError::ProcessingLimitExceeded)?;
        if self.nodes > MAX_SD_JWT_JSON_NODES {
            return Err(IetfSdJwtVcError::ProcessingLimitExceeded);
        }
        Ok(())
    }
}

fn next_depth(depth: usize) -> Result<usize, IetfSdJwtVcError> {
    depth
        .checked_add(1)
        .ok_or(IetfSdJwtVcError::ProcessingLimitExceeded)
}

/// Validate, match, and resolve disclosures against an issuer payload.
pub(crate) fn process_sd_jwt_disclosures(
    payload: &LegacyJsonValue,
    encoded_disclosures: &[String],
) -> Result<ProcessedSdJwt, IetfSdJwtVcError> {
    process_sd_jwt_disclosures_with(payload, encoded_disclosures, |index, acceptance| {
        acceptance.resolve_with_retries(index.iter())
    })
}

fn process_sd_jwt_disclosures_with(
    payload: &LegacyJsonValue,
    encoded_disclosures: &[String],
    accept: impl FnOnce(
        &BTreeMap<String, usize>,
        &mut DisclosureAcceptance<'_>,
    ) -> Result<(), IetfSdJwtVcError>,
) -> Result<ProcessedSdJwt, IetfSdJwtVcError> {
    let root = payload.as_object().ok_or(IetfSdJwtVcError::InvalidInput)?;
    if root.contains_key("aka_vcts") {
        reallyme_sd_jwt::validate_sd_jwt_vc_type_claims(payload)
            .map_err(|_| IetfSdJwtVcError::InvalidInput)?;
    }
    let hash_algorithm = parse_sd_alg(root)?;
    if encoded_disclosures.len() > MAX_SD_JWT_DISCLOSURES {
        return Err(IetfSdJwtVcError::InvalidCompactFormat);
    }

    let mut budget = Budget { nodes: 0 };
    let mut expected = crate::guard_json::StringSetOwner::new();
    collect_digests(payload, ValuePosition::Root, 0, &mut budget, &mut expected)?;
    if expected.is_empty() && !encoded_disclosures.is_empty() {
        return Err(IetfSdJwtVcError::MissingSdClaim);
    }

    let mut decoded = Vec::new();
    decoded
        .try_reserve_exact(encoded_disclosures.len())
        .map_err(|_| IetfSdJwtVcError::ProcessingLimitExceeded)?;
    let mut digest_index = crate::guard_json::StringIndexOwner::new();
    for (index, encoded) in encoded_disclosures.iter().enumerate() {
        let mut digest = Zeroizing::new(hash_algorithm.digest_b64url(encoded));
        if digest_index.contains_key(digest.as_str()) {
            return Err(IetfSdJwtVcError::InvalidDisclosure);
        }
        digest_index.insert(core::mem::take(&mut *digest), index);
        decoded.push(decode_disclosure(encoded)?);
    }

    accept(
        &digest_index,
        &mut DisclosureAcceptance {
            expected: &mut expected,
            decoded: &decoded,
            budget: &mut budget,
        },
    )?;

    let mut resolver = Resolver {
        disclosures: &decoded,
        digest_index: &digest_index,
        budget: Budget { nodes: 0 },
    };
    let resolved = resolver.resolve(payload, ValuePosition::Root, 0)?;
    Ok(ProcessedSdJwt {
        resolved,
        disclosures: decoded,
    })
}

struct DisclosureAcceptance<'a> {
    expected: &'a mut BTreeSet<String>,
    decoded: &'a [DecodedDisclosure],
    budget: &'a mut Budget,
}

impl DisclosureAcceptance<'_> {
    fn resolve_with_retries<'a>(
        &mut self,
        ordered: impl ExactSizeIterator<Item = (&'a String, &'a usize)> + Clone,
    ) -> Result<(), IetfSdJwtVcError> {
        let mut accepted = Vec::new();
        let count = self.decoded.len();
        accepted
            .try_reserve_exact(count)
            .map_err(|_| IetfSdJwtVcError::ProcessingLimitExceeded)?;
        accepted.resize(count, false);
        // The digest index drives acceptance order. Decoded entries retain
        // their presentation order for reconstruction and verified output.
        resolve_disclosure_dependencies(ordered, &mut accepted, |digest, index| {
            if !self.expected.contains(digest) {
                return Ok(false);
            }
            self.register(index, |_| {})?;
            Ok(true)
        })
    }

    fn register(
        &mut self,
        index: usize,
        observe: impl FnOnce(&BTreeSet<String>),
    ) -> Result<(), IetfSdJwtVcError> {
        let disclosure = self
            .decoded
            .get(index)
            .ok_or(IetfSdJwtVcError::InvalidDisclosure)?;
        let value = match &disclosure.content {
            DisclosureContent::ObjectProperty { value, .. }
            | DisclosureContent::ArrayElement { value } => value,
        };
        let mut nested = crate::guard_json::StringSetOwner::new();
        validate_disclosed_subtree(self.budget, |depth, budget| {
            collect_digests(value, ValuePosition::Nested, depth, budget, &mut nested)
        })?;
        // An observer can inspect validated candidates. Only a successful
        // merge authorizes use of the newly registered commitments.
        observe(&nested);
        merge_disclosure_digests(nested.iter().map(String::as_str), |digest| {
            !self.expected.contains(digest) && self.expected.insert(digest.to_owned())
        })
    }
}

fn decode_disclosure(encoded: &str) -> Result<DecodedDisclosure, IetfSdJwtVcError> {
    if encoded.is_empty() || encoded.len() > MAX_SD_JWT_DISCLOSURE_BYTES {
        return Err(IetfSdJwtVcError::InvalidDisclosure);
    }
    let bytes = Zeroizing::new(base64url_to_bytes(encoded).map_err(|error| {
        IetfSdJwtVcError::Upstream(identity_core_primitives::map_codec_error::base64url(
            error,
            (IetfSdJwtVcError::InvalidDisclosure).into(),
        ))
    })?);
    use reallyme_ssi_proto::generated::legacy_json::{
        __buffa::oneof::legacy_json_value::Kind, LegacyJsonValue,
    };
    let parsed: LegacyJsonValue = buffa::DecodeOptions::new()
        .with_max_message_size(MAX_SD_JWT_DISCLOSURE_BYTES)
        .decode_json_from_slice(&bytes)
        .map_err(|_| IetfSdJwtVcError::InvalidDisclosure)?;
    let Some(Kind::ArrayValue(array)) = &parsed.kind else {
        return Err(IetfSdJwtVcError::InvalidDisclosure);
    };
    let element_count = array.values.len();
    if element_count != OBJECT_DISCLOSURE_ELEMENTS && element_count != ARRAY_DISCLOSURE_ELEMENTS {
        return Err(IetfSdJwtVcError::InvalidDisclosure);
    }
    let Some(Kind::StringValue(salt)) = array.values.first().and_then(|value| value.kind.as_ref())
    else {
        return Err(IetfSdJwtVcError::InvalidDisclosure);
    };
    if salt.trim().is_empty() || salt.len() > MAX_DISCLOSURE_SALT_BYTES {
        return Err(IetfSdJwtVcError::InvalidDisclosure);
    }
    let name = if element_count == OBJECT_DISCLOSURE_ELEMENTS {
        let Some(Kind::StringValue(name)) =
            array.values.get(1).and_then(|value| value.kind.as_ref())
        else {
            return Err(IetfSdJwtVcError::InvalidDisclosure);
        };
        if name.trim().is_empty() || SD_JWT_STRUCTURAL_CLAIMS.contains(&name.as_ref()) {
            return Err(IetfSdJwtVcError::InvalidDisclosure);
        }
        Some(name)
    } else {
        None
    };
    let value = array
        .values
        .last()
        .ok_or(IetfSdJwtVcError::InvalidDisclosure)?;
    // Validate framing before allocating compatibility data. Every malformed
    // or incomplete earlier subtree remains in a generated wiping owner.
    let content = match name {
        Some(name) => DisclosureContent::ObjectProperty {
            name: name.as_ref().to_owned(),
            value: value.clone(),
        },
        None => DisclosureContent::ArrayElement {
            value: value.clone(),
        },
    };
    Ok(DecodedDisclosure {
        salt: salt.as_ref().to_owned(),
        content,
    })
}

fn is_array_placeholder(object: &LegacyJsonObject) -> bool {
    object.len() == 1 && object.contains_key(ARRAY_DIGEST_CLAIM_NAME)
}

fn validate_disclosed_subtree(
    budget: &mut Budget,
    visit: impl FnOnce(usize, &mut Budget) -> Result<(), IetfSdJwtVcError>,
) -> Result<(), IetfSdJwtVcError> {
    // Each encoded subtree has its own depth origin and shares the
    // validation count already charged to the issuer and its disclosures.
    visit(0, budget)
}

fn visit_validation_node(
    depth: usize,
    budget: &mut Budget,
    visit_children: impl FnOnce(&mut Budget) -> Result<(), IetfSdJwtVcError>,
) -> Result<(), IetfSdJwtVcError> {
    budget.visit(depth)?;
    visit_children(budget)
}

fn collect_digests(
    value: &LegacyJsonValue,
    position: ValuePosition,
    depth: usize,
    budget: &mut Budget,
    out: &mut BTreeSet<String>,
) -> Result<(), IetfSdJwtVcError> {
    visit_validation_node(depth, budget, |budget| {
        match (value.as_object(), value.as_array()) {
            (Some(object), _) => {
                if is_array_placeholder(object) {
                    if position != ValuePosition::ArrayElement {
                        return Err(IetfSdJwtVcError::ReservedClaimKey);
                    }
                    let digest = object
                        .get(ARRAY_DIGEST_CLAIM_NAME)
                        .and_then(LegacyJsonValue::as_str)
                        .ok_or(IetfSdJwtVcError::InvalidSdClaim)?;
                    return insert_unique_digest(out, digest);
                }
                if object.contains_key(ARRAY_DIGEST_CLAIM_NAME)
                    || (position != ValuePosition::Root && object.contains_key(SD_ALG_CLAIM_NAME))
                {
                    return Err(IetfSdJwtVcError::ReservedClaimKey);
                }
                if let Some(sd) = object.get(SD_CLAIM_NAME) {
                    let digests = sd.as_array().ok_or(IetfSdJwtVcError::InvalidSdClaim)?;
                    for digest in digests {
                        let digest = digest.as_str().ok_or(IetfSdJwtVcError::InvalidSdClaim)?;
                        insert_unique_digest(out, digest)?;
                    }
                }
                let child_depth = next_depth(depth)?;
                for (key, child) in object.entries() {
                    if key == SD_CLAIM_NAME || key == SD_ALG_CLAIM_NAME {
                        continue;
                    }
                    collect_digests(child, ValuePosition::Nested, child_depth, budget, out)?;
                }
                Ok(())
            }
            (_, Some(array)) => {
                let child_depth = next_depth(depth)?;
                for child in array {
                    collect_digests(child, ValuePosition::ArrayElement, child_depth, budget, out)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    })
}

fn insert_unique_digest(out: &mut BTreeSet<String>, digest: &str) -> Result<(), IetfSdJwtVcError> {
    validate_new_digest(digest.is_empty(), || {
        !out.contains(digest) && out.insert(digest.to_owned())
    })
}

fn validate_new_digest(empty: bool, insert: impl FnOnce() -> bool) -> Result<(), IetfSdJwtVcError> {
    if empty || !insert() {
        return Err(IetfSdJwtVcError::InvalidSdClaim);
    }
    Ok(())
}

fn merge_disclosure_digests<Digest>(
    nested: impl IntoIterator<Item = Digest>,
    mut insert: impl FnMut(Digest) -> bool,
) -> Result<(), IetfSdJwtVcError> {
    // Collection checks each tree for duplicates. The merge catches a
    // commitment reused across the issuer and revealed disclosure trees.
    for digest in nested {
        validate_new_digest(false, || insert(digest))?;
    }
    Ok(())
}

include!("process_disclosures/resolve_claims.rs");
