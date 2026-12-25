// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

include!("generated/section_02_models_api.rs");

impl SdJwtProcessingPolicy {
    /// Clamp caller-supplied limits to the crate's hard processing ceilings.
    pub(crate) fn clamped(self) -> Self {
        SdJwtProcessingPolicy {
            max_depth: self.max_depth.min(MAX_SD_JWT_PROCESSING_DEPTH),
            max_nodes: self.max_nodes.min(MAX_SD_JWT_PROCESSING_NODES),
        }
    }
}

impl Default for SdJwtProcessingPolicy {
    fn default() -> Self {
        SdJwtProcessingPolicy {
            max_depth: DEFAULT_MAX_DEPTH,
            max_nodes: DEFAULT_MAX_NODES,
        }
    }
}

include!("generated/section_02_operations_api.rs");

fn process_sd_jwt_payload_impl(
    mut payload: LegacyJsonValue,
    encoded_disclosures: &[String],
    policy: SdJwtProcessingPolicy,
) -> Result<LegacyJsonValue, SdJwtEnvelopeError> {
    validate_claim_graph(&payload, SdJwtEnvelopeError::InvalidIssuerJwt)?;
    let result = resolve_sd_jwt_payload(&payload, encoded_disclosures, policy)
        .map(|mut resolved| resolved.payload.take());
    zeroize_json_value(&mut payload);
    result
}

pub(crate) fn resolve_sd_jwt_payload(
    payload: &LegacyJsonValue,
    encoded_disclosures: &[String],
    policy: SdJwtProcessingPolicy,
) -> Result<ResolvedSdJwtPayload, SdJwtEnvelopeError> {
    resolve_sd_jwt_payload_with(payload, encoded_disclosures, policy, accept_disclosures)
}

type PendingDisclosures = Vec<Option<(GuardedDigest, DisclosureKind)>>;
type AcceptedDisclosures = HashMap<GuardedDigest, DisclosureKind>;

fn resolve_sd_jwt_payload_with(
    payload: &LegacyJsonValue,
    encoded_disclosures: &[String],
    policy: SdJwtProcessingPolicy,
    accept: impl FnOnce(
        PendingDisclosures,
        &mut HashSet<GuardedDigest>,
        SdJwtProcessingPolicy,
        &mut usize,
    ) -> Result<AcceptedDisclosures, SdJwtEnvelopeError>,
) -> Result<ResolvedSdJwtPayload, SdJwtEnvelopeError> {
    crate::compact::validate_disclosure_count(encoded_disclosures.len())?;
    if payload.get("aka_vcts").is_some() {
        crate::credential_types::project_types(payload)?;
    }
    let policy = policy.clamped();
    let root = payload
        .as_object()
        .ok_or(SdJwtEnvelopeError::PayloadNotObject)?;
    let hash_algorithm = resolve_hash_algorithm(root)?;

    let mut nodes = 0usize;
    let mut expected_digests = HashSet::new();
    validate_value(
        payload,
        ValuePosition::Root,
        0,
        policy,
        &mut nodes,
        &mut expected_digests,
    )?;
    let pending = decode_pending_disclosures(encoded_disclosures, hash_algorithm)?;
    let disclosures = accept(pending, &mut expected_digests, policy, &mut nodes)?;
    let mut resolver = ResolveClaims {
        disclosures: &disclosures,
        policy,
        nodes: 0,
        path: Vec::new(),
        disclosure_paths: AuthenticatedDisclosurePaths::default(),
    };
    let payload = JsonOwner::new(resolver.value(payload, 0)?);
    Ok(ResolvedSdJwtPayload {
        payload,
        disclosure_paths: resolver.disclosure_paths,
    })
}

/// Structural position of a JSON value inside an SD-JWT payload.
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum ValuePosition {
    /// The issuer payload root, the only place `_sd_alg` may appear.
    Root,
    /// A direct array element, the only place a `{"...": digest}` placeholder
    /// may appear.
    ArrayElement,
    /// Any other nested position.
    Nested,
}

fn resolve_hash_algorithm(
    root: &LegacyJsonObject,
) -> Result<SdJwtHashAlgorithm, SdJwtEnvelopeError> {
    match root.get(SD_ALG_CLAIM_NAME) {
        Some(value) => SdJwtHashAlgorithm::parse(
            value
                .as_str()
                .ok_or(SdJwtEnvelopeError::InvalidHashAlgorithmClaim)?,
        ),
        None => Ok(SdJwtHashAlgorithm::default_for_sd_jwt()),
    }
}

fn decode_pending_disclosures(
    encoded_disclosures: &[String],
    hash_algorithm: SdJwtHashAlgorithm,
) -> Result<PendingDisclosures, SdJwtEnvelopeError> {
    let mut pending = Vec::new();
    pending
        .try_reserve_exact(encoded_disclosures.len())
        .map_err(|_| SdJwtEnvelopeError::InputTooLarge)?;
    let mut seen = HashSet::with_capacity(encoded_disclosures.len());
    for encoded in encoded_disclosures {
        let disclosure = decode_disclosure(encoded)?;
        let digest: GuardedDigest = digest_disclosure(disclosure.encoded(), hash_algorithm)?.into();
        if !seen.insert(digest.clone()) {
            return Err(SdJwtEnvelopeError::DuplicateDisclosure);
        }
        pending.push(Some((digest, disclosure.into_kind())));
    }

    Ok(pending)
}

fn accept_disclosures(
    mut pending: PendingDisclosures,
    expected_digests: &mut HashSet<GuardedDigest>,
    policy: SdJwtProcessingPolicy,
    nodes: &mut usize,
) -> Result<AcceptedDisclosures, SdJwtEnvelopeError> {
    let mut accepted = HashMap::with_capacity(pending.len());
    resolve_disclosure_dependencies(&mut pending, |(digest, disclosure)| {
        if !expected_digests.contains(&digest) {
            return Ok(Some((digest, disclosure)));
        }
        let nested = collect_disclosure_value_digests(&disclosure, policy, nodes)?;
        merge_disclosure_digests(nested, |digest| expected_digests.insert(digest))?;
        if accepted.insert(digest, disclosure).is_some() {
            return Err(SdJwtEnvelopeError::DuplicateDisclosure);
        }
        Ok(None)
    })?;
    Ok(accepted)
}

/// Shape-validate a disclosed value before any embedded digests become reachable.
///
/// Disclosed values obey the same structural rules as the issuer payload:
/// `_sd_alg` is forbidden, `...` may appear only as an array placeholder, and
/// every digest must be globally unique across the whole disclosure graph.
fn collect_disclosure_value_digests(
    disclosure: &DisclosureKind,
    policy: SdJwtProcessingPolicy,
    nodes: &mut usize,
) -> Result<HashSet<GuardedDigest>, SdJwtEnvelopeError> {
    let value = match disclosure {
        DisclosureKind::ObjectProperty { claim_value, .. }
        | DisclosureKind::ArrayElement { claim_value } => claim_value,
    };

    let mut nested = HashSet::new();
    validate_disclosed_subtree(nodes, |depth, nodes| {
        validate_value(
            value,
            ValuePosition::Nested,
            depth,
            policy,
            nodes,
            &mut nested,
        )
    })?;
    Ok(nested)
}

fn merge_disclosure_digests<Digest>(
    nested: impl IntoIterator<Item = Digest>,
    mut insert: impl FnMut(Digest) -> bool,
) -> Result<(), SdJwtEnvelopeError> {
    // Each subtree has already checked its own uniqueness. Keep the same
    // global set for every authenticated subtree that follows.
    for digest in nested {
        if !insert(digest) {
            return Err(SdJwtEnvelopeError::DuplicateDigest);
        }
    }

    Ok(())
}

fn validate_disclosed_subtree(
    nodes: &mut usize,
    visit: impl FnOnce(usize, &mut usize) -> Result<(), SdJwtEnvelopeError>,
) -> Result<(), SdJwtEnvelopeError> {
    // Each encoded subtree has its own depth origin and shares the
    // validation count already charged to the issuer and its disclosures.
    visit(0, nodes)
}

fn visit_validation_node(
    depth: usize,
    policy: SdJwtProcessingPolicy,
    nodes: &mut usize,
    visit_children: impl FnOnce(&mut usize) -> Result<(), SdJwtEnvelopeError>,
) -> Result<(), SdJwtEnvelopeError> {
    count_node(depth, policy, nodes)?;
    visit_children(nodes)
}

fn validate_value(
    value: &LegacyJsonValue,
    position: ValuePosition,
    depth: usize,
    policy: SdJwtProcessingPolicy,
    nodes: &mut usize,
    seen: &mut HashSet<GuardedDigest>,
) -> Result<(), SdJwtEnvelopeError> {
    visit_validation_node(depth, policy, nodes, |nodes| {
        match (value.as_object(), value.as_array()) {
            (Some(object), _) => validate_object(object, position, depth, policy, nodes, seen),
            (_, Some(array)) => {
                let child_depth = next_depth(depth)?;
                for item in array {
                    validate_value(
                        item,
                        ValuePosition::ArrayElement,
                        child_depth,
                        policy,
                        nodes,
                        seen,
                    )?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    })
}

fn validate_object(
    object: &LegacyJsonObject,
    position: ValuePosition,
    depth: usize,
    policy: SdJwtProcessingPolicy,
    nodes: &mut usize,
    seen: &mut HashSet<GuardedDigest>,
) -> Result<(), SdJwtEnvelopeError> {
    if let Some(digest) = select_array_placeholder(
        position,
        object.len() == 1,
        object.get(ARRAY_DIGEST_CLAIM_NAME),
    )? {
        insert_digest(seen, digest)?;
        return Ok(());
    }

    validate_hash_claim_placement(position, object.contains_key(SD_ALG_CLAIM_NAME))?;

    if let Some(sd_value) = object.get(SD_CLAIM_NAME) {
        let sd_array = sd_value
            .as_array()
            .ok_or(SdJwtEnvelopeError::InvalidDigestPlaceholder)?;
        for digest in sd_array {
            let digest = digest
                .as_str()
                .ok_or(SdJwtEnvelopeError::InvalidDigestPlaceholder)?;
            insert_digest(seen, digest)?;
        }
    }

    let child_depth = next_depth(depth)?;
    for (key, nested) in object.entries() {
        validate_object_member_placement(key)?;
        if key == SD_CLAIM_NAME || key == SD_ALG_CLAIM_NAME {
            continue;
        }
        validate_value(
            nested,
            ValuePosition::Nested,
            child_depth,
            policy,
            nodes,
            seen,
        )?;
    }

    Ok(())
}

struct ResolveClaims<'a> {
    disclosures: &'a AcceptedDisclosures,
    policy: SdJwtProcessingPolicy,
    nodes: usize,
    path: Vec<TraversedPathStep<'a>>,
    disclosure_paths: AuthenticatedDisclosurePaths,
}

#[derive(Clone, Copy)]
enum ClaimSource {
    Clear,
    Disclosure,
}

impl<'a> ResolveClaims<'a> {
    fn value(
        &mut self,
        value: &'a LegacyJsonValue,
        depth: usize,
    ) -> Result<LegacyJsonValue, SdJwtEnvelopeError> {
        count_node(depth, self.policy, &mut self.nodes)?;
        match (value.as_object(), value.as_array()) {
            (Some(object), _) => self.object(object, depth),
            (_, Some(array)) => self.array(array, depth),
            _ => Ok(value.clone()),
        }
    }

    fn child(
        &mut self,
        step: SdJwtDisclosurePathComponent<'a>,
        value: &'a LegacyJsonValue,
        source: ClaimSource,
        parent_depth: usize,
    ) -> Result<LegacyJsonValue, SdJwtEnvelopeError> {
        self.path.push(step.into());
        let result = resolve_disclosed_child(parent_depth, |depth| self.value(value, depth));
        if result.is_ok() && matches!(source, ClaimSource::Disclosure) {
            self.disclosure_paths.record(&mut self.path);
        }
        self.path.pop();
        result
    }

    fn object(
        &mut self,
        object: &'a LegacyJsonObject,
        depth: usize,
    ) -> Result<LegacyJsonValue, SdJwtEnvelopeError> {
        let mut owner = JsonOwner::new(LegacyJsonValue::from(LegacyJsonObject::default()));
        let resolved = owner
            .as_object_mut()
            .ok_or(SdJwtEnvelopeError::PayloadNotObject)?;
        for (key, nested) in object.entries() {
            if key == SD_CLAIM_NAME || key == SD_ALG_CLAIM_NAME || key == ARRAY_DIGEST_CLAIM_NAME {
                continue;
            }
            let child = self.child(
                SdJwtDisclosurePathComponent::Name(key),
                nested,
                ClaimSource::Clear,
                depth,
            )?;
            resolved.insert(key.as_str().to_owned(), child);
        }

        if let Some(digests) = object.get(SD_CLAIM_NAME) {
            let digests = digests
                .as_array()
                .ok_or(SdJwtEnvelopeError::InvalidDigestPlaceholder)?;
            for digest in digests {
                let digest = digest
                    .as_str()
                    .ok_or(SdJwtEnvelopeError::InvalidDigestPlaceholder)?;
                if let Some((name, value)) = select_disclosed_object_claim(
                    self.disclosures.get(digest),
                    depth == 0,
                    |name| resolved.contains_key(name),
                )? {
                    let child = self.child(
                        SdJwtDisclosurePathComponent::Name(name),
                        value,
                        ClaimSource::Disclosure,
                        depth,
                    )?;
                    resolved.insert(name.to_owned(), child);
                }
            }
        }

        Ok(owner.take())
    }

    fn array(
        &mut self,
        array: &'a [LegacyJsonValue],
        depth: usize,
    ) -> Result<LegacyJsonValue, SdJwtEnvelopeError> {
        // Resolution never emits more elements than the validated source array.
        // Reserve before copying claims so populated storage never grows.
        let mut children = Vec::new();
        children
            .try_reserve_exact(array.len())
            .map_err(|_| SdJwtEnvelopeError::InputTooLarge)?;
        let mut owner = JsonOwner::new(LegacyJsonValue::from(children));
        let resolved = owner
            .as_array_mut()
            .ok_or(SdJwtEnvelopeError::InvalidDigestPlaceholder)?;
        for item in array {
            let Some((value, source)) = self.array_item(item)? else {
                continue;
            };
            // Omitted placeholders never consume a position in the processed array.
            resolved.push(self.child(
                SdJwtDisclosurePathComponent::Index(resolved.len()),
                value,
                source,
                depth,
            )?);
        }

        Ok(owner.take())
    }

    fn array_item(
        &self,
        item: &'a LegacyJsonValue,
    ) -> Result<Option<(&'a LegacyJsonValue, ClaimSource)>, SdJwtEnvelopeError> {
        if let Some(object) = item.as_object() {
            if let Some(digest) = select_array_placeholder(
                ValuePosition::ArrayElement,
                object.len() == 1,
                object.get(ARRAY_DIGEST_CLAIM_NAME),
            )? {
                return select_disclosed_array_value(self.disclosures.get(digest))
                    .map(|value| value.map(|value| (value, ClaimSource::Disclosure)));
            }
        }
        Ok(Some((item, ClaimSource::Clear)))
    }
}

fn resolve_disclosed_child<T>(
    parent_depth: usize,
    resolve: impl FnOnce(usize) -> Result<T, SdJwtEnvelopeError>,
) -> Result<T, SdJwtEnvelopeError> {
    // The selected value occupies its authenticated parent's child slot.
    resolve(next_depth(parent_depth)?)
}

fn insert_digest(
    seen: &mut HashSet<GuardedDigest>,
    digest: &str,
) -> Result<(), SdJwtEnvelopeError> {
    if digest.is_empty() || !seen.insert(digest.into()) {
        return Err(SdJwtEnvelopeError::DuplicateDigest);
    }
    Ok(())
}

fn next_depth(depth: usize) -> Result<usize, SdJwtEnvelopeError> {
    depth
        .checked_add(1)
        .ok_or(SdJwtEnvelopeError::ProcessingDepthExceeded)
}

fn count_node(
    depth: usize,
    policy: SdJwtProcessingPolicy,
    nodes: &mut usize,
) -> Result<(), SdJwtEnvelopeError> {
    if depth > policy.max_depth {
        return Err(SdJwtEnvelopeError::ProcessingDepthExceeded);
    }
    *nodes = nodes
        .checked_add(1)
        .ok_or(SdJwtEnvelopeError::ProcessingNodeLimitExceeded)?;
    if *nodes > policy.max_nodes {
        return Err(SdJwtEnvelopeError::ProcessingNodeLimitExceeded);
    }
    Ok(())
}
