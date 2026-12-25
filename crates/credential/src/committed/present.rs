// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Selective proofs for cryptographically bound committed credentials.
//! The verifier supplies its own challenge and trusted issuer key. This proof
//! authenticates the openings and holder, leaving issuer authority, status
//! and consent decisions to the application.

use std::collections::BTreeSet;

use crypto_core::Algorithm;
use reallyme_credential_claims::{
    public_key_bytes, validate_claims_commitment, verify_claim_opening, MerkleTreeInfo,
};
use reallyme_crypto::sha2::digest;
use zeroize::Zeroizing;

use super::{
    error::VcError,
    issue::CredentialPayloadSigner,
    limits::MAX_COMMITMENT_CLAIMS,
    model::{ClaimOpening, CredentialEnvelope, HolderBinding, SubjectPrivateBundle},
    verify::verify_credential,
};

const DOMAIN: &[u8] = b"ReallyMe/CommittedPresentation/v1\0";
const MAX_OPENINGS: usize = 64;
const MAX_PATH_BYTES: usize = 1024;
const MAX_AUDIENCE_BYTES: usize = 2048;
const MAX_SIGNATURE_BYTES: usize = 49_856;
const MAX_DISCLOSED_BYTES: usize = 1_048_576;

include!("generated/present_models_api.rs");

include!("generated/present_providers_api.rs");

include!("generated/present_methods_api.rs");

fn present_impl<'a>(
    envelope: &CredentialEnvelope,
    bundle: &'a SubjectPrivateBundle,
    challenge: &Challenge<'_>,
    context: &VerificationContext<'_>,
    signer: &dyn CredentialPayloadSigner,
) -> Result<Presentation<'a>, VcError> {
    validate_request(envelope, challenge, context.now)?;
    if bundle.claims.len() > MAX_COMMITMENT_CLAIMS
        || usize::try_from(bundle.tree.count).ok() != Some(bundle.claims.len())
        || bundle.issuer_signature != envelope.issuer_signature
    {
        return Err(VcError::InvalidCredential);
    }
    let verified = verify_credential(envelope, context.issuer_algorithm, context.issuer_key, None)?;
    if bundle.envelope_hash != verified.envelope_hash {
        return Err(VcError::ProofBindingMismatch);
    }
    let mut openings = Vec::new();
    openings
        .try_reserve_exact(challenge.paths.len())
        .map_err(|_| VcError::InvalidCredential)?;
    for path in challenge.paths {
        let mut matches = bundle
            .claims
            .iter()
            .filter(|claim| claim.claim_path == *path);
        let opening = matches.next().ok_or(VcError::ProofBindingMismatch)?;
        if matches.next().is_some() {
            return Err(VcError::ProofBindingMismatch);
        }
        openings.push(opening);
    }
    let mut proof = Presentation {
        tree: bundle.tree,
        openings,
        signature: Zeroizing::default(),
    };
    let (algorithm, key) = holder_key(envelope)?;
    if signer.algorithm() != algorithm {
        return Err(VcError::ProofBindingMismatch);
    }
    let payload = transcript(envelope, &verified.envelope_hash, challenge, &proof)?;
    proof.signature = Zeroizing::new(signer.sign_payload(&payload)?);
    verify_holder(algorithm, &key, &payload, &proof.signature)?;
    Ok(proof)
}

fn verify_impl<'a>(
    envelope: &CredentialEnvelope,
    proof: &'a Presentation<'a>,
    expected: &Challenge<'_>,
    context: &VerificationContext<'_>,
    store: &dyn ChallengeStore,
) -> Result<&'a [&'a ClaimOpening], VcError> {
    validate_request(envelope, expected, context.now)?;
    let verified = verify_credential(envelope, context.issuer_algorithm, context.issuer_key, None)?;
    let (algorithm, key) = holder_key(envelope)?;
    let payload = transcript(envelope, &verified.envelope_hash, expected, proof)?;
    verify_holder(algorithm, &key, &payload, &proof.signature)?;
    store.consume(expected, expected.expires_at.min(envelope.valid_until))?;
    Ok(&proof.openings)
}

fn validate_request(
    envelope: &CredentialEnvelope,
    challenge: &Challenge<'_>,
    now: i64,
) -> Result<(), VcError> {
    if challenge.paths.is_empty()
        || challenge.paths.len() > MAX_OPENINGS
        || challenge.audience.is_empty()
        || challenge.audience.len() > MAX_AUDIENCE_BYTES
        || challenge
            .audience
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        || challenge.nonce.iter().all(|byte| *byte == 0)
        || now < envelope.valid_from
        || now >= envelope.valid_until
        || now >= challenge.expires_at
    {
        return Err(VcError::ProofBindingMismatch);
    }
    let mut paths = BTreeSet::new();
    for path in challenge.paths {
        if path.len() > MAX_PATH_BYTES || !paths.insert(*path) {
            return Err(VcError::ProofBindingMismatch);
        }
    }
    validate_claims_commitment(&envelope.claims_commitment).map_err(|_| VcError::InvalidCredential)
}

fn holder_key(envelope: &CredentialEnvelope) -> Result<(Algorithm, Vec<u8>), VcError> {
    let HolderBinding::CryptographicKey(key) = &envelope.subject.holder_binding else {
        return Err(VcError::UnsupportedProfile);
    };
    let algorithm = key
        .alg
        .crypto_signature_algorithm()
        .ok_or(VcError::UnsupportedProfile)?;
    let bytes = public_key_bytes(key).map_err(|_| VcError::InvalidCredential)?;
    Ok((algorithm, bytes))
}

fn verify_holder(
    algorithm: Algorithm,
    key: &[u8],
    payload: &[u8],
    signature: &[u8],
) -> Result<(), VcError> {
    if signature.is_empty() || signature.len() > MAX_SIGNATURE_BYTES {
        return Err(VcError::ProofBindingSignatureInvalid);
    }
    crypto_dispatch::verify(algorithm, key, payload, signature)
        .map_err(|_| VcError::ProofBindingSignatureInvalid)
}

// All fields following the domain have fixed widths. The envelope hash
// commits to the issuer, holder key and Merkle root. Each index and path
// identifies a unique authenticated leaf in that tree.
fn transcript(
    envelope: &CredentialEnvelope,
    hash: &[u8; 32],
    challenge: &Challenge<'_>,
    proof: &Presentation<'_>,
) -> Result<Zeroizing<Vec<u8>>, VcError> {
    if proof.openings.len() != challenge.paths.len() {
        return Err(VcError::ProofBindingMismatch);
    }
    let mut payload = Zeroizing::new(Vec::new());
    payload.extend_from_slice(DOMAIN);
    payload.extend_from_slice(hash);
    payload.extend_from_slice(digest(challenge.audience.as_bytes()).as_bytes());
    payload.extend_from_slice(challenge.nonce);
    payload.extend_from_slice(&challenge.expires_at.to_be_bytes());
    payload.extend_from_slice(&proof.tree.count.to_be_bytes());
    payload.extend_from_slice(&proof.tree.depth.to_be_bytes());
    let mut indices = BTreeSet::new();
    let mut bytes = 0usize;
    for (opening, path) in proof.openings.iter().zip(challenge.paths) {
        bytes = bytes
            .checked_add(opening.value.len())
            .ok_or(VcError::InvalidCredential)?;
        if opening.claim_path != *path
            || !indices.insert(opening.index)
            || bytes > MAX_DISCLOSED_BYTES
        {
            return Err(VcError::ProofBindingMismatch);
        }
        verify_claim_opening(&envelope.claims_commitment, &proof.tree, opening)
            .map_err(|_| VcError::ProofBindingMismatch)?;
        payload.extend_from_slice(&opening.index.to_be_bytes());
        payload.extend_from_slice(digest(path.as_bytes()).as_bytes());
    }
    Ok(payload)
}
