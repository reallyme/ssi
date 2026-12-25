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

include!("generated/proposal_domain_api.rs");

impl core::fmt::Debug for DidUpdateProposalDigest {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DidUpdateProposalDigest([REDACTED])")
    }
}

include!("generated/proposal_providers_api.rs");

impl DidUpdateProposalDigest {
    #[must_use]
    const fn as_bytes_impl(&self) -> &[u8; SHA256_BYTES] {
        &self.0
    }
}

include!("generated/proposal_models_api.rs");

impl ZeroizeOnDrop for DidUpdateProposal<'_> {}

impl core::fmt::Debug for DidUpdateProposal<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DidUpdateProposal([REDACTED])")
    }
}

include!("generated/proposal_methods_api.rs");

impl<'a> DidUpdateProposal<'a> {
    fn prepare_impl(
        options: UpdateOptions<'a>,
        public_key_lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, UpdateError> {
        Self::prepare_for_format(options, public_key_lookup, CoreFormat::ProjectionBound)
    }

    fn prepare_public_v1_impl(
        options: UpdateOptions<'a>,
        public_key_lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, UpdateError> {
        Self::prepare_for_format(options, public_key_lookup, CoreFormat::PublicV1)
    }

    fn prepare_controller_replacement_impl(
        previous: &'a DIDDocument,
        controllers: &[&str],
    ) -> Result<Self, UpdateError> {
        Self::prepare_controller_replacement_for_format(
            previous,
            controllers,
            CoreFormat::ProjectionBound,
        )
    }

    fn prepare_public_v1_controller_replacement_impl(
        previous: &'a DIDDocument,
        controllers: &[&str],
    ) -> Result<Self, UpdateError> {
        Self::prepare_controller_replacement_for_format(previous, controllers, CoreFormat::PublicV1)
    }

    fn prepare_verification_method_addition_impl(
        previous: &'a DIDDocument,
        method: &VerificationMethod,
    ) -> Result<Self, UpdateError> {
        Self::prepare_verification_method_change(previous, method, VerificationMethodAction::Add)
    }

    fn prepare_verification_method_removal_impl(
        previous: &'a DIDDocument,
        method: &VerificationMethod,
    ) -> Result<Self, UpdateError> {
        Self::prepare_verification_method_change(previous, method, VerificationMethodAction::Remove)
    }

    fn open_impl(previous: &'a DIDDocument, document: DIDDocument) -> Result<Self, UpdateError> {
        Self::open_for_format(previous, document, CoreFormat::ProjectionBound)
    }

    fn open_public_v1_impl(
        previous: &'a DIDDocument,
        document: DIDDocument,
    ) -> Result<Self, UpdateError> {
        Self::open_for_format(previous, document, CoreFormat::PublicV1)
    }

    const fn document_impl(&self) -> &DIDDocument {
        &self.document
    }

    fn signing_input_impl(&self) -> &[u8] {
        self.signing_input.as_slice()
    }

    const fn digest_impl(&self) -> &DidUpdateProposalDigest {
        &self.digest
    }

    fn verify_attestation_impl(&self, attestation: &Attestation) -> Result<(), UpdateError> {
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

    fn finalize_impl(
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
