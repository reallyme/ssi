// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Staging and authorizing a did:me transition with independent signers.

use reallyme_codec::base64url::base64url_to_bytes;
use reallyme_crypto::sha2::digest;
use reallyme_did_types::{Attestation, Controller, DIDDocument, VerificationMethod};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::engine::{prepare_unsigned_update, prepare_unsigned_verification_method_update};
use super::{UpdateError, UpdateMetadata, UpdateOptions, UpdateRelationships};
use crate::core::CoreFormat;
use crate::identifier::{core_signature_input, is_valid_did_me};
use crate::validate::attestation::validate_attestation_signature;
use crate::validate::authority::{decode_core_authority, CoreAuthority};
use crate::validate::did_document::{validate_with_authority, AttestationAuthority};
use crate::validate::limits::{MAX_ATTESTATIONS, MAX_CONTROLLERS, MAX_VERIFICATION_METHODS};
use crate::validate::projection::validate_projection_for_format;
use crate::validate::transition::{
    validate_previous_core, validate_transition, validate_transition_links,
};
use crate::validate::{DidValidationCode, DomainVerificationEnv};

fn focused_update_options<'a>(
    previous: &'a DIDDocument,
    authority: &CoreAuthority,
) -> UpdateOptions<'a> {
    UpdateOptions {
        old: previous,
        rotate: Default::default(),
        allowed: authority.update_policy.allowed_verification_methods.clone(),
        threshold: authority.update_policy.threshold,
        deactivate: false,
        services: None,
        domain_verification: None,
        relationships: UpdateRelationships::inherit(),
        metadata: UpdateMetadata {
            also_known_as: None,
            hardware_bound: None,
            biometric_protected: None,
            user_verification_method: None,
            device_model: None,
        },
        created: None,
    }
}

fn method_is_referenced(document: &DIDDocument, method: &VerificationMethod) -> bool {
    [
        &document.authentication,
        &document.assertion_method,
        &document.key_agreement,
        &document.capability_invocation,
    ]
    .into_iter()
    .any(|relationship| relationship.contains(&method.id))
        || document
            .update_policy
            .as_ref()
            .is_some_and(|policy| policy.allowed_verification_methods.contains(&method.id))
}

const SHA256_BYTES: usize = 32;

enum VerificationMethodAction {
    Add,
    Remove,
}

/// SHA-256 of the v1 signing input for a specific proposed successor.
/// Custodians sign the input itself using their admitted signature algorithm.
#[derive(PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct DidUpdateProposalDigest([u8; SHA256_BYTES]);

impl core::fmt::Debug for DidUpdateProposalDigest {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DidUpdateProposalDigest([REDACTED])")
    }
}

impl DidUpdateProposalDigest {
    /// Bytes used by a proposal transport or persistence layer.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SHA256_BYTES] {
        &self.0
    }
}

/// A valid unsigned successor bound to a previously trusted did:me document.
///
/// The caller establishes trust in `previous` and checks that it is still the
/// current head when submitting a final update. An unsigned proposal can be
/// transported using the existing DID Document contract and reopened by each
/// custodian before they sign or verify an attestation.
pub struct DidUpdateProposal<'a> {
    previous: &'a DIDDocument,
    document: DIDDocument,
    authority: Zeroizing<CoreAuthority>,
    signing_input: Zeroizing<Vec<u8>>,
    digest: DidUpdateProposalDigest,
    format: CoreFormat,
}

impl ZeroizeOnDrop for DidUpdateProposal<'_> {}

impl core::fmt::Debug for DidUpdateProposal<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DidUpdateProposal([REDACTED])")
    }
}

impl<'a> DidUpdateProposal<'a> {
    /// Prepare an unsigned update in SSI's projection-bound format.
    pub fn prepare(
        options: UpdateOptions<'a>,
        public_key_lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, UpdateError> {
        Self::prepare_for_format(options, public_key_lookup, CoreFormat::ProjectionBound)
    }

    /// Prepare an unsigned update in the public did:me v1 format.
    pub fn prepare_public_v1(
        options: UpdateOptions<'a>,
        public_key_lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, UpdateError> {
        Self::prepare_for_format(options, public_key_lookup, CoreFormat::PublicV1)
    }

    /// Prepare a controller-set replacement in SSI's projection-bound format.
    ///
    /// `previous` must be the trusted head. Its existing update policy signs
    /// the replacement. The new controller set continues to use the committed
    /// keys and key relationships. Transfer or retirement of key custody is a
    /// separate operation. Any proof of the previous core CID is left behind.
    pub fn prepare_controller_replacement(
        previous: &'a DIDDocument,
        controllers: &[&str],
    ) -> Result<Self, UpdateError> {
        Self::prepare_controller_replacement_for_format(
            previous,
            controllers,
            CoreFormat::ProjectionBound,
        )
    }

    /// Prepare a controller-set replacement in the public did:me v1 format.
    ///
    /// The trusted head and custody requirements are the same as for
    /// [`Self::prepare_controller_replacement`].
    pub fn prepare_public_v1_controller_replacement(
        previous: &'a DIDDocument,
        controllers: &[&str],
    ) -> Result<Self, UpdateError> {
        Self::prepare_controller_replacement_for_format(previous, controllers, CoreFormat::PublicV1)
    }

    /// Declare an exact public verification method in an unsigned successor.
    /// The subject and all existing key relationships and authority are retained.
    pub fn prepare_verification_method_addition(
        previous: &'a DIDDocument,
        method: &VerificationMethod,
    ) -> Result<Self, UpdateError> {
        Self::prepare_verification_method_change(previous, method, VerificationMethodAction::Add)
    }

    /// Remove the exact public verification method from an unsigned successor.
    /// Removal requires the method to have no verification relationship or
    /// update authority in the active DID state.
    pub fn prepare_verification_method_removal(
        previous: &'a DIDDocument,
        method: &VerificationMethod,
    ) -> Result<Self, UpdateError> {
        Self::prepare_verification_method_change(previous, method, VerificationMethodAction::Remove)
    }

    /// Check and reopen an unsigned projection-bound successor against the trusted head.
    pub fn open(previous: &'a DIDDocument, document: DIDDocument) -> Result<Self, UpdateError> {
        Self::open_for_format(previous, document, CoreFormat::ProjectionBound)
    }

    /// Check and reopen an unsigned public did:me v1 successor against the trusted head.
    pub fn open_public_v1(
        previous: &'a DIDDocument,
        document: DIDDocument,
    ) -> Result<Self, UpdateError> {
        Self::open_for_format(previous, document, CoreFormat::PublicV1)
    }

    /// The proposed DID Document before any attestations have been attached.
    #[must_use]
    pub const fn document(&self) -> &DIDDocument {
        &self.document
    }

    /// The exact `did:me:v1:core` domain tag followed by canonical DAG-CBOR bytes.
    #[must_use]
    pub fn signing_input(&self) -> &[u8] {
        self.signing_input.as_slice()
    }

    /// A digest that can be compared when reopening the proposed successor.
    #[must_use]
    pub const fn digest(&self) -> &DidUpdateProposalDigest {
        &self.digest
    }

    /// Verify one custodian's signature and eligibility under the committed
    /// previous update policy. Threshold and distinct-key checks apply at submission.
    pub fn verify_attestation(&self, attestation: &Attestation) -> Result<(), UpdateError> {
        if !self
            .authority
            .update_policy
            .allowed_verification_methods
            .contains(&attestation.vm)
        {
            return Err(UpdateError::PolicyViolation);
        }
        let method = self
            .authority
            .verification_methods
            .iter()
            .find(|method| method.id == attestation.vm)
            .ok_or(UpdateError::PolicyViolation)?;
        validate_attestation_signature(method, attestation, &self.signing_input)
            .map_err(|_| UpdateError::InvalidAttestation)
    }

    /// Authenticate the exact proposed document with the submitted attestations.
    /// The transition validator checks each signature, distinct keys, and the
    /// threshold and profile of the previous committed update authority.
    /// The result lists the attestations in verification-method order.
    pub fn finalize(
        self,
        attestations: Vec<Attestation>,
        env: DomainVerificationEnv,
    ) -> Result<DIDDocument, UpdateError> {
        let mut document = self.document;
        document.attestations = attestations;
        if document.attestations.len() > MAX_ATTESTATIONS {
            return Err(UpdateError::InvalidAttestation);
        }
        let result = validate_transition(self.previous, &document, env, self.format);
        if result.ok {
            document
                .attestations
                .sort_by(|left, right| left.vm.cmp(&right.vm));
            return Ok(document);
        }
        if result.errors.iter().any(|issue| {
            matches!(
                issue.code,
                DidValidationCode::AttestationInvalid
                    | DidValidationCode::AttestationSignatureInvalid
            )
        }) {
            return Err(UpdateError::InvalidAttestation);
        }
        if result
            .errors
            .iter()
            .any(|issue| issue.code == DidValidationCode::AttestationPolicyNotSatisfied)
        {
            return Err(UpdateError::PolicyViolation);
        }
        Err(UpdateError::InvalidState)
    }

    fn prepare_for_format(
        options: UpdateOptions<'a>,
        public_key_lookup: impl Fn(&str) -> Option<String>,
        format: CoreFormat,
    ) -> Result<Self, UpdateError> {
        let previous = options.old;
        let authority = committed_authority(previous, format, true)?;
        let document = prepare_unsigned_update(options, None, public_key_lookup, format)?;
        Self::open_with_authority(previous, document, authority, format)
    }

    fn prepare_controller_replacement_for_format(
        previous: &'a DIDDocument,
        controllers: &[&str],
        format: CoreFormat,
    ) -> Result<Self, UpdateError> {
        let replacement = validate_controller_replacement(previous, controllers)?;
        let authority = committed_authority(previous, format, true)?;
        let document = prepare_unsigned_update(
            focused_update_options(previous, &authority),
            Some(replacement),
            |_| None,
            format,
        )?;
        Self::open_with_authority(previous, document, authority, format)
    }

    fn prepare_verification_method_change(
        previous: &'a DIDDocument,
        method: &VerificationMethod,
        action: VerificationMethodAction,
    ) -> Result<Self, UpdateError> {
        let format = CoreFormat::ProjectionBound;
        let authority = committed_authority(previous, format, true)?;
        let fragment_valid = method.id.strip_prefix('#').is_some_and(|fragment| {
            !fragment.is_empty()
                && fragment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
        });
        if method.controller != previous.id || !fragment_valid || method.vm_type != "Multikey" {
            return Err(UpdateError::UnknownVerificationMethod);
        }
        let mut methods = Zeroizing::new(previous.verification_method.clone());
        let index = methods.iter().position(|existing| existing.id == method.id);
        let adding = matches!(action, VerificationMethodAction::Add);
        match (action, index) {
            (VerificationMethodAction::Add, None) if methods.len() < MAX_VERIFICATION_METHODS => {
                methods.push(method.clone());
            }
            (VerificationMethodAction::Remove, Some(index))
                if methods.get(index) == Some(method) =>
            {
                if method_is_referenced(previous, method) {
                    return Err(UpdateError::VerificationMethodInUse);
                }
                // An unbound method must exactly match the active public
                // material. A reused fragment alone cannot remove a new key.
                methods.remove(index).zeroize();
            }
            _ => return Err(UpdateError::UnknownVerificationMethod),
        }
        let document = prepare_unsigned_verification_method_update(
            focused_update_options(previous, &authority),
            methods,
            format,
        )?;
        if adding && !document.verification_method.contains(method) {
            return Err(UpdateError::UnknownVerificationMethod);
        }
        Self::open_with_authority(previous, document, authority, format)
    }

    fn open_for_format(
        previous: &'a DIDDocument,
        document: DIDDocument,
        format: CoreFormat,
    ) -> Result<Self, UpdateError> {
        let authority = committed_authority(previous, format, false)?;
        Self::open_with_authority(previous, document, authority, format)
    }

    fn open_with_authority(
        previous: &'a DIDDocument,
        document: DIDDocument,
        authority: Zeroizing<CoreAuthority>,
        format: CoreFormat,
    ) -> Result<Self, UpdateError> {
        validate_transition_links(previous, &document)?;
        let validation = validate_with_authority(
            &document,
            DomainVerificationEnv {
                resolve_txt: None,
                fetch_url: None,
            },
            AttestationAuthority::Proposal,
            format,
        );
        if !validation.ok {
            return Err(UpdateError::InvalidState);
        }
        let core = base64url_to_bytes(&document.core_cbor)
            .map(Zeroizing::new)
            .map_err(|_| UpdateError::InvalidState)?;
        let signing_input = core_signature_input(&core)
            .map(Zeroizing::new)
            .map_err(|source| UpdateError::from_component(source, UpdateError::InvalidState))?;
        let digest = DidUpdateProposalDigest(*digest(&signing_input).as_bytes());
        Ok(Self {
            previous,
            document,
            authority,
            signing_input,
            digest,
            format,
        })
    }
}

fn validate_controller_replacement(
    previous: &DIDDocument,
    controllers: &[&str],
) -> Result<Zeroizing<Vec<String>>, UpdateError> {
    if controllers.is_empty()
        || controllers.len() > MAX_CONTROLLERS
        || !controllers.iter().copied().all(is_valid_did_me)
    {
        return Err(UpdateError::InvalidControllerReplacement);
    }

    // DID order has no effect on membership. Reject duplicate identifiers and
    // a permutation of the current set before constructing a signed successor.
    let mut replacement = controllers.to_vec();
    replacement.sort_unstable();
    if replacement
        .windows(2)
        .any(|pair| matches!(pair, [left, right] if left == right))
    {
        return Err(UpdateError::InvalidControllerReplacement);
    }
    let existing = match &previous.controller {
        Controller::Single(did) => core::slice::from_ref(did),
        Controller::Multiple(dids) => dids.as_slice(),
        _ => return Err(UpdateError::InvalidState),
    };
    if existing.len() > MAX_CONTROLLERS {
        return Err(UpdateError::InvalidState);
    }
    let mut existing = existing.iter().map(String::as_str).collect::<Vec<_>>();
    existing.sort_unstable();
    existing.dedup();
    if existing == replacement {
        return Err(UpdateError::InvalidControllerReplacement);
    }
    Ok(Zeroizing::new(
        replacement.into_iter().map(str::to_owned).collect(),
    ))
}

fn committed_authority(
    previous: &DIDDocument,
    format: CoreFormat,
    builds_from_projection: bool,
) -> Result<Zeroizing<CoreAuthority>, UpdateError> {
    let validated = validate_previous_core(previous, format);
    let core = validated
        .core
        .as_ref()
        .filter(|_| validated.ok)
        .ok_or(UpdateError::InvalidState)?;
    if builds_from_projection && !validate_projection_for_format(previous, core, format).ok {
        return Err(UpdateError::InvalidState);
    }
    let authority = decode_core_authority(&previous.id, core)
        .map(Zeroizing::new)
        .ok_or(UpdateError::InvalidState)?;
    if authority
        .update_policy
        .allowed_verification_methods
        .is_empty()
    {
        return Err(UpdateError::PolicyViolation);
    }
    Ok(authority)
}
