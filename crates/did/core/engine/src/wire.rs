// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verification of the public did:me v1 canonical core history.

use std::collections::HashSet;

use identity_core_primitives::{alg_str_to_alg, did_multikey::decode_did_multikey};
use reallyme_codec::cbor::{CborValue, decode_dag_cbor, encode_dag_cbor};
use reallyme_codec::multibase::base58btc_decode;
use reallyme_codec::multikey::parse_multikey;
use reallyme_crypto::core::Algorithm;
use reallyme_ssi_proto::generated::proto::meid::did::v1::CoreEnvelope;
use reallyme_ssi_proto::generated::proto::reallyme::crypto::v1::SignatureAlgorithm;
use zeroize::Zeroizing;

use crate::core::CoreFormat;
use crate::hashing::compute_core_bytes_cid;
use crate::identifier::{core_signature_input, is_valid_did_me, verify_genesis_core_identifier};
use crate::validate::authority::{CoreAuthority, decode_core_authority};
use crate::validate::core::validate_core_members;
use crate::validate::limits::{
    MAX_ATTESTATIONS, MAX_CONTROLLERS, MAX_CORE_CBOR_ENCODED_BYTES, MAX_KEY_HISTORY_ENTRIES,
};

/// Audit-safe diagnostic for public core verification.
#[derive(Copy, Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum CoreHistoryErrorReason {
    /// The DID syntax or genesis commitment did not match.
    #[error("invalid did:me identifier")]
    Identifier,
    /// The input crossed a supported resource limit.
    #[error("core history exceeds its supported bounds")]
    Limit,
    /// The core did not contain canonical DAG-CBOR.
    #[error("canonical core bytes are invalid")]
    Encoding,
    /// The hash of the exact core bytes did not match its CID.
    #[error("core commitment does not match")]
    Commitment,
    /// The core shape, predecessor or sequence was invalid.
    #[error("invalid canonical state transition")]
    Transition,
    /// The committed authority or verification relationships were invalid.
    #[error("invalid committed update policy")]
    Policy,
    /// A signature or the authorized quorum failed verification.
    #[error("invalid core attestation")]
    Attestation,
}

/// Core verification failed before an authenticated head could be returned.
#[derive(Copy, Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("{reason}")]
pub struct CoreHistoryError {
    /// Stable diagnostic for this failure.
    pub reason: CoreHistoryErrorReason,
}

impl From<CoreHistoryErrorReason> for CoreHistoryError {
    fn from(reason: CoreHistoryErrorReason) -> Self {
        Self { reason }
    }
}

/// A cryptographically authenticated tip. The resolver still establishes
/// freshness and pins the branch according to its independently enrolled policy.
pub struct VerifiedCoreHead<'a> {
    envelope: &'a CoreEnvelope,
    state: CborValue,
    sequence: u64,
    terminal: bool,
}

impl<'a> VerifiedCoreHead<'a> {
    /// Return the original protobuf envelope, including the signed core bytes.
    pub fn envelope(&self) -> &'a CoreEnvelope {
        self.envelope
    }

    /// Return the authenticated canonical core map.
    pub fn state(&self) -> &CborValue {
        &self.state
    }

    /// Return the committed sequence number.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Return whether this core closed the identifier.
    pub fn is_terminal(&self) -> bool {
        self.terminal
    }
}

/// Verify a genesis-to-tip history using SSI's local codec and signature providers.
/// Callers that enroll a stronger algorithm-family policy must also enforce it.
pub fn verify_core_history<'a>(
    did: &str,
    envelopes: &'a [CoreEnvelope],
) -> Result<VerifiedCoreHead<'a>, CoreHistoryError> {
    if !is_valid_did_me(did) {
        return Err(CoreHistoryErrorReason::Identifier.into());
    }
    if envelopes.is_empty() || envelopes.len() > MAX_KEY_HISTORY_ENTRIES {
        return Err(CoreHistoryErrorReason::Limit.into());
    }

    let mut prior: Option<(VerifiedCoreHead<'a>, Zeroizing<CoreAuthority>)> = None;
    for envelope in envelopes {
        let bytes: &[u8] = envelope.core_cbor.as_ref();
        let cid: &str = envelope.cid.as_ref();
        if bytes.len() > MAX_CORE_CBOR_ENCODED_BYTES
            || envelope.attestations.len() > MAX_ATTESTATIONS
        {
            return Err(CoreHistoryErrorReason::Limit.into());
        }
        if compute_core_bytes_cid(bytes) != cid {
            return Err(CoreHistoryErrorReason::Commitment.into());
        }
        let state = decode_dag_cbor(bytes).map_err(|_| CoreHistoryErrorReason::Encoding)?;
        let canonical =
            Zeroizing::new(encode_dag_cbor(&state).map_err(|_| CoreHistoryErrorReason::Encoding)?);
        if canonical.as_slice() != bytes {
            return Err(CoreHistoryErrorReason::Encoding.into());
        }
        let sequence = match member(&state, "sequence") {
            Some(CborValue::Int(value)) if *value > 0 && *value <= 9_007_199_254_740_991 => {
                u64::try_from(*value).map_err(|_| CoreHistoryErrorReason::Transition)?
            }
            _ => return Err(CoreHistoryErrorReason::Transition.into()),
        };
        let mut issues = Vec::new();
        validate_core_members(&state, sequence, CoreFormat::PublicV1, &mut issues);
        if !issues.is_empty() || text(&state, "id") != Some(did) || !valid_controllers(&state) {
            return Err(CoreHistoryErrorReason::Transition.into());
        }
        let authority = Zeroizing::new(
            decode_core_authority(did, &state).ok_or(CoreHistoryErrorReason::Policy)?,
        );
        check_relationships(&state, &authority)?;
        let terminal = authority
            .update_policy
            .allowed_verification_methods
            .is_empty();
        let signer = if let Some((previous, allowed)) = &prior {
            if previous.terminal
                || previous.sequence.checked_add(1) != Some(sequence)
                || text(&state, "prev") != Some(previous.envelope.cid.as_ref())
                || (terminal
                    && member(&state, "controller") != member(&previous.state, "controller"))
            {
                return Err(CoreHistoryErrorReason::Transition.into());
            }
            allowed
        } else {
            if sequence != 1 || terminal {
                return Err(CoreHistoryErrorReason::Transition.into());
            }
            verify_wire_genesis(did, &state)?;
            &authority
        };
        verify_attestations(envelope, signer)?;
        prior = Some((
            VerifiedCoreHead {
                envelope,
                state,
                sequence,
                terminal,
            },
            authority,
        ));
    }
    prior
        .map(|(head, _)| head)
        .ok_or_else(|| CoreHistoryErrorReason::Limit.into())
}

fn verify_attestations(
    envelope: &CoreEnvelope,
    authority: &CoreAuthority,
) -> Result<(), CoreHistoryError> {
    let input = Zeroizing::new(
        core_signature_input(envelope.core_cbor.as_ref())
            .map_err(|_| CoreHistoryErrorReason::Limit)?,
    );
    let mut used = HashSet::new();
    for attestation in envelope.attestations.iter() {
        let selector: &str = attestation.vm.as_ref();
        if !authority
            .update_policy
            .allowed_verification_methods
            .iter()
            .any(|id| id == selector)
        {
            return Err(CoreHistoryErrorReason::Attestation.into());
        }
        let method = authority
            .verification_methods
            .iter()
            .find(|method| method.id == selector)
            .ok_or(CoreHistoryErrorReason::Policy)?;
        let label = method
            .algorithm
            .as_deref()
            .ok_or(CoreHistoryErrorReason::Policy)?;
        let (algorithm, expected) = suite(label).ok_or(CoreHistoryErrorReason::Policy)?;
        if attestation.alg.as_known() != Some(expected)
            || !used.insert(method.public_key_multibase.as_str())
        {
            return Err(CoreHistoryErrorReason::Attestation.into());
        }
        let key = raw_key(label, &method.public_key_multibase)?;
        reallyme_crypto::dispatch::verify(algorithm, &key, &input, attestation.sig.as_ref())
            .map_err(|_| CoreHistoryErrorReason::Attestation)?;
    }
    if u64::try_from(used.len()).map_err(|_| CoreHistoryErrorReason::Limit)?
        < authority.update_policy.threshold.unwrap_or(1)
    {
        return Err(CoreHistoryErrorReason::Attestation.into());
    }
    Ok(())
}

fn check_relationships(
    state: &CborValue,
    authority: &CoreAuthority,
) -> Result<(), CoreHistoryError> {
    let methods = &authority.verification_methods;
    let policy = &authority.update_policy;
    let mut last_selector = None;
    let mut raw_keys = HashSet::new();
    for method in methods {
        let selector = method.id.as_str();
        let label = method
            .algorithm
            .as_deref()
            .ok_or(CoreHistoryErrorReason::Policy)?;
        raw_key(label, &method.public_key_multibase)?;
        if method.vm_type != "Multikey"
            || !selector.starts_with('#')
            || last_selector.is_some_and(|last| last >= selector)
            || !raw_keys.insert(method.public_key_multibase.as_str())
        {
            return Err(CoreHistoryErrorReason::Policy.into());
        }
        last_selector = Some(selector);
    }
    let mut allowed = HashSet::new();
    if policy.allowed_verification_methods.is_empty() {
        if policy.threshold.is_some() || !methods.is_empty()
            || !["authenticationKeys", "assertionKeys", "keyAgreementKeys", "services"].iter()
                .all(|field| matches!(member(state, field), Some(CborValue::Array(items)) if items.is_empty()))
        {
            return Err(CoreHistoryErrorReason::Transition.into());
        }
        return Ok(());
    }
    for selector in &policy.allowed_verification_methods {
        let method = methods
            .iter()
            .find(|method| method.id == *selector)
            .ok_or(CoreHistoryErrorReason::Policy)?;
        if !allowed.insert(selector) || method.algorithm.as_deref().and_then(suite).is_none() {
            return Err(CoreHistoryErrorReason::Policy.into());
        }
    }
    let count = u64::try_from(allowed.len()).map_err(|_| CoreHistoryErrorReason::Limit)?;
    if policy.threshold.unwrap_or(1) > count {
        return Err(CoreHistoryErrorReason::Policy.into());
    }
    for field in ["authenticationKeys", "assertionKeys", "keyAgreementKeys"] {
        let Some(CborValue::Array(items)) = member(state, field) else {
            return Err(CoreHistoryErrorReason::Policy.into());
        };
        let mut seen = HashSet::new();
        for item in items {
            let CborValue::String(selector) = item else {
                return Err(CoreHistoryErrorReason::Policy.into());
            };
            if !seen.insert(selector) || !methods.iter().any(|method| method.id == *selector) {
                return Err(CoreHistoryErrorReason::Policy.into());
            }
        }
    }
    Ok(())
}

fn raw_key(label: &str, multikey: &str) -> Result<Zeroizing<Vec<u8>>, CoreHistoryError> {
    if matches!(label, "SLH-DSA-SHA2-128s" | "SLH-DSA-SHA2-256s") {
        let algorithm = alg_str_to_alg(label).map_err(|_| CoreHistoryErrorReason::Policy)?;
        let key =
            decode_did_multikey(algorithm, multikey).map_err(|_| CoreHistoryErrorReason::Policy)?;
        return Ok(Zeroizing::new(key.public_key().to_vec()));
    }
    let shake_multicodec: Option<([u8; 2], usize)> = match label {
        "SLH-DSA-SHAKE-128s" => Some(([0xa1, 0x24], 32)),
        "SLH-DSA-SHAKE-256s" => Some(([0xa9, 0x24], 64)),
        _ => None,
    };
    if let Some((prefix, key_length)) = shake_multicodec {
        let encoded = multikey
            .strip_prefix('z')
            .filter(|body| body.len() <= 100)
            .ok_or(CoreHistoryErrorReason::Policy)?;
        let buffers =
            Zeroizing::new(base58btc_decode(encoded).map_err(|_| CoreHistoryErrorReason::Policy)?);
        let key = buffers
            .strip_prefix(prefix.as_slice())
            .filter(|key| key.len() == key_length)
            .ok_or(CoreHistoryErrorReason::Policy)?;
        return Ok(Zeroizing::new(key.to_vec()));
    }
    let key = parse_multikey(multikey).map_err(|_| CoreHistoryErrorReason::Policy)?;
    if key.algorithm_name() != label {
        return Err(CoreHistoryErrorReason::Policy.into());
    }
    Ok(Zeroizing::new(key.into_public_key()))
}

fn suite(label: &str) -> Option<(Algorithm, SignatureAlgorithm)> {
    type Wire = SignatureAlgorithm;
    match label {
        "Ed25519" => Some((Algorithm::Ed25519, Wire::SIGNATURE_ALGORITHM_ED25519)),
        "ML-DSA-44" => Some((Algorithm::MlDsa44, Wire::SIGNATURE_ALGORITHM_ML_DSA_44)),
        "ML-DSA-65" => Some((Algorithm::MlDsa65, Wire::SIGNATURE_ALGORITHM_ML_DSA_65)),
        "ML-DSA-87" => Some((Algorithm::MlDsa87, Wire::SIGNATURE_ALGORITHM_ML_DSA_87)),
        "SLH-DSA-SHA2-128s" => Some((
            Algorithm::SlhDsaSha2_128s,
            Wire::SIGNATURE_ALGORITHM_SLH_DSA_SHA2_128S,
        )),
        "SLH-DSA-SHA2-256s" => Some((
            Algorithm::SlhDsaSha2_256s,
            Wire::SIGNATURE_ALGORITHM_SLH_DSA_SHA2_256S,
        )),
        "SLH-DSA-SHAKE-128s" => Some((
            Algorithm::SlhDsaShake128s,
            Wire::SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_128S,
        )),
        "SLH-DSA-SHAKE-256s" => Some((
            Algorithm::SlhDsaShake256s,
            Wire::SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_256S,
        )),
        _ => None,
    }
}

fn verify_wire_genesis(did: &str, state: &CborValue) -> Result<(), CoreHistoryError> {
    verify_genesis_core_identifier(did, state)
        .map_err(|_| CoreHistoryErrorReason::Identifier.into())
}

fn valid_controllers(state: &CborValue) -> bool {
    match member(state, "controller") {
        Some(CborValue::String(did)) => is_valid_did_me(did),
        Some(CborValue::Array(items)) if !items.is_empty() && items.len() <= MAX_CONTROLLERS => {
            let mut seen = HashSet::new();
            items.iter().all(|item| matches!(item, CborValue::String(did) if is_valid_did_me(did) && seen.insert(did)))
        }
        _ => false,
    }
}

fn member<'a>(value: &'a CborValue, name: &str) -> Option<&'a CborValue> {
    let CborValue::Map(fields) = value else {
        return None;
    };
    fields
        .iter()
        .find_map(|(key, value)| (key == name).then_some(value))
}

fn text<'a>(value: &'a CborValue, name: &str) -> Option<&'a str> {
    match member(value, name) {
        Some(CborValue::String(value)) => Some(value),
        _ => None,
    }
}

const DELEGATION_TYPE: &str = "https://did-me.org/spec/v1/#delegation-service";
const STATUS_TYPE: &str = "https://did-me.org/mandate/v1#status-service";

/// A key whose role was committed by the authenticated DID.
#[derive(Clone, Copy)]
pub struct MandateMethod<'a> {
    /// Local verification method fragment.
    pub id: &'a str,
    /// Canonical did:me algorithm label.
    pub algorithm: &'a str,
    /// Canonical Multikey encoding.
    pub multikey: &'a str,
}

/// The issuer and publisher claims decoded from an authenticated core.
/// A relying party pairs them with its independent enrollment and fresh head.
pub struct DidMandatePolicy<'a> {
    /// Issuance keys in canonical selector order.
    pub issuance: Vec<MandateMethod<'a>>,
    /// Required issuance quorum.
    pub threshold: usize,
    /// Invocation keys in canonical selector order.
    pub invocation: Vec<MandateMethod<'a>>,
    /// Status publisher identifier.
    pub status_authority: &'a str,
    /// Status key for per-CID records or the lattice checkpoint proof.
    pub status_key: MandateMethod<'a>,
    /// Optional second checkpoint key for the independent signature family.
    pub commitment_key: Option<MandateMethod<'a>>,
    /// Signed admission retirement commitment at this update, when present.
    pub retirement: Option<&'a CborValue>,
}

impl VerifiedCoreHead<'_> {
    /// Resolve the two signed Mandate services. Reserve every claimed key's
    /// role so a controller or application relationship cannot silently acquire
    /// issuance, invocation or status authority through a key alias.
    pub fn mandate_policy(&self) -> Result<DidMandatePolicy<'_>, CoreHistoryError> {
        if self.terminal {
            return Err(CoreHistoryErrorReason::Policy.into());
        }
        let delegation = service(&self.state, "#delegation", DELEGATION_TYPE)?;
        let status = service(&self.state, "#mandate-registry", STATUS_TYPE)?;
        let issuance = methods(&self.state, delegation, "capabilityDelegationKeys")?;
        let invocation = methods(&self.state, delegation, "capabilityInvocationKeys")?;
        let threshold = match member(delegation, "delegationThreshold") {
            Some(CborValue::Int(value)) => {
                usize::try_from(*value).map_err(|_| CoreHistoryErrorReason::Policy)?
            }
            _ => return Err(CoreHistoryErrorReason::Policy.into()),
        };
        let authority = text(status, "authority").ok_or(CoreHistoryErrorReason::Policy)?;
        let status_key = find_method(
            &self.state,
            text(status, "statusKey").ok_or(CoreHistoryErrorReason::Policy)?,
        )?;
        let commitment_key = match member(status, "commitmentKey") {
            Some(CborValue::String(id)) => Some(find_method(&self.state, id)?),
            Some(_) => return Err(CoreHistoryErrorReason::Policy.into()),
            None => None,
        };
        if threshold > issuance.len()
            || (threshold == 0) != issuance.is_empty()
            || !authority.contains(':')
            || !matches!(delegation, CborValue::Map(fields) if fields.len() == 4)
            || !text(delegation, "state")
                .is_some_and(|cid| cid.starts_with("bafyrgq") && cid.len() == 110)
            || !matches!(status, CborValue::Map(fields) if fields.iter().all(|(key, _)| matches!(key.as_str(), "authority" | "statusKey" | "commitmentKey" | "retirement")))
            || commitment_key.is_some_and(|key| {
                status_key.algorithm != "ML-DSA-87"
                    || !matches!(key.algorithm, "SLH-DSA-SHA2-256s" | "SLH-DSA-SHAKE-256s")
            })
        {
            return Err(CoreHistoryErrorReason::Policy.into());
        }
        let mut used = HashSet::new();
        for name in ["authenticationKeys", "assertionKeys", "keyAgreementKeys"] {
            reserved_relationships(&self.state, name, &mut used)?;
        }
        let update = member(&self.state, "updatePolicy").ok_or(CoreHistoryErrorReason::Policy)?;
        reserved_relationships(update, "allowedVerificationMethods", &mut used)?;
        for method in issuance
            .iter()
            .chain(&invocation)
            .copied()
            .chain([status_key])
            .chain(commitment_key)
        {
            if suite(method.algorithm).is_none() || !used.insert(method.id) {
                return Err(CoreHistoryErrorReason::Policy.into());
            }
        }
        Ok(DidMandatePolicy {
            issuance,
            threshold,
            invocation,
            status_authority: authority,
            status_key,
            commitment_key,
            retirement: member(status, "retirement"),
        })
    }
}

fn reserved_relationships<'a>(
    value: &'a CborValue,
    name: &str,
    used: &mut HashSet<&'a str>,
) -> Result<(), CoreHistoryError> {
    let Some(CborValue::Array(references)) = member(value, name) else {
        return Err(CoreHistoryErrorReason::Policy.into());
    };
    for reference in references {
        let CborValue::String(id) = reference else {
            return Err(CoreHistoryErrorReason::Policy.into());
        };
        used.insert(id);
    }
    Ok(())
}

pub(crate) fn invocation_projection(core: &CborValue) -> Result<Vec<String>, CoreHistoryError> {
    let Some(CborValue::Array(services)) = member(core, "services") else {
        return Err(CoreHistoryErrorReason::Policy.into());
    };
    if !services.iter().any(|entry| {
        text(entry, "id") == Some("#delegation") || text(entry, "type") == Some(DELEGATION_TYPE)
    }) {
        return Ok(Vec::new());
    }
    let endpoint = service(core, "#delegation", DELEGATION_TYPE)?;
    methods(core, endpoint, "capabilityInvocationKeys")
        .map(|methods| methods.iter().map(|method| method.id.to_owned()).collect())
}

pub(crate) fn invocation_from_core_bytes(bytes: &[u8]) -> Result<Vec<String>, CoreHistoryError> {
    let core = decode_dag_cbor(bytes).map_err(|_| CoreHistoryErrorReason::Encoding)?;
    invocation_projection(&core)
}

fn service<'a>(
    state: &'a CborValue,
    id: &str,
    kind: &str,
) -> Result<&'a CborValue, CoreHistoryError> {
    let Some(CborValue::Array(services)) = member(state, "services") else {
        return Err(CoreHistoryErrorReason::Policy.into());
    };
    let mut candidates = services
        .iter()
        .filter(|service| text(service, "id") == Some(id) || text(service, "type") == Some(kind));
    let service = candidates.next().ok_or(CoreHistoryErrorReason::Policy)?;
    if text(service, "id") != Some(id)
        || text(service, "type") != Some(kind)
        || candidates.next().is_some()
    {
        return Err(CoreHistoryErrorReason::Policy.into());
    }
    member(service, "serviceEndpoint").ok_or_else(|| CoreHistoryErrorReason::Policy.into())
}

fn methods<'a>(
    core: &'a CborValue,
    delegation: &CborValue,
    field: &str,
) -> Result<Vec<MandateMethod<'a>>, CoreHistoryError> {
    let Some(CborValue::Array(selectors)) = member(delegation, field) else {
        return Err(CoreHistoryErrorReason::Policy.into());
    };
    let mut methods = Vec::with_capacity(selectors.len());
    let mut last = None;
    for value in selectors {
        let CborValue::String(id) = value else {
            return Err(CoreHistoryErrorReason::Policy.into());
        };
        if last.is_some_and(|previous| previous >= id.as_str()) {
            return Err(CoreHistoryErrorReason::Policy.into());
        }
        methods.push(find_method(core, id)?);
        last = Some(id.as_str());
    }
    Ok(methods)
}

fn find_method<'a>(core: &'a CborValue, id: &str) -> Result<MandateMethod<'a>, CoreHistoryError> {
    let Some(CborValue::Array(keys)) = member(core, "controllerKeys") else {
        return Err(CoreHistoryErrorReason::Policy.into());
    };
    let method = keys
        .iter()
        .find(|key| text(key, "id") == Some(id))
        .ok_or(CoreHistoryErrorReason::Policy)?;
    Ok(MandateMethod {
        id: text(method, "id").ok_or(CoreHistoryErrorReason::Policy)?,
        algorithm: text(method, "algorithm").ok_or(CoreHistoryErrorReason::Policy)?,
        multikey: text(method, "publicKeyMultibase").ok_or(CoreHistoryErrorReason::Policy)?,
    })
}
