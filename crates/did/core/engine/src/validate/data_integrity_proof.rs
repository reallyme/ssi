// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_did_types::{DIDDocument, DataIntegrityProof};

use crate::validate::diagnostic::{DidValidationCode, DidValidationIssue, DidValidationLocation};

/// Result of Data Integrity proof schema validation.
#[derive(Debug, Clone)]
pub struct DataIntegrityProofValidationResult {
    /// Whether the optional proof is absent or schema-valid.
    pub ok: bool,

    /// Machine-readable validation issues collected for callers and tests.
    pub errors: Vec<DidValidationIssue>,
}

fn proof_issue() -> DidValidationIssue {
    DidValidationIssue::new(
        DidValidationCode::DataIntegrityProofInvalid,
        DidValidationLocation::DataIntegrityProof,
    )
}

/// Performs schema validation for a did:me Data Integrity proof.
///
/// The proof type, cryptosuite, purpose, verification-method reference, creation
/// time, and compact-JWS shape are checked. This function does not perform the
/// cryptographic JWS verification required for proof authentication.
pub fn validate_data_integrity_proof_schema(
    doc: &DIDDocument,
) -> DataIntegrityProofValidationResult {
    let mut errors = Vec::new();

    let proof = match &doc.data_integrity_proof {
        None => {
            return DataIntegrityProofValidationResult { ok: true, errors };
        }
        Some(p) => p,
    };

    validate_one(proof, &mut errors);

    DataIntegrityProofValidationResult {
        ok: errors.is_empty(),
        errors,
    }
}

fn validate_one(p: &DataIntegrityProof, errors: &mut Vec<DidValidationIssue>) {
    // type
    if p.proof_type != "DataIntegrityProof" {
        errors.push(proof_issue());
    }

    // cryptosuite
    let suite = p.cryptosuite.as_deref().and_then(|label| {
        reallyme_data_integrity::DataIntegrityCryptosuite::from_did_me_label(label).ok()
    });
    if suite.is_none() {
        errors.push(proof_issue());
    }

    match p.proof_purpose.as_deref() {
        Some("assertionMethod") => {}
        _ => errors.push(proof_issue()),
    }

    // verificationMethod
    match p.verification_method.as_deref() {
        Some(vm) if is_fragment_ref(vm) => {}
        _ => errors.push(proof_issue()),
    }

    // The did:me spec treats created as informational. A verifier may require
    // the field for proof shape, but must not reject a proof solely because of
    // timestamp parsing, clock skew, freshness, or timezone policy.
    if suite == Some(reallyme_data_integrity::DataIntegrityCryptosuite::Es256JwsCid2025)
        && p.created.as_deref().is_none_or(str::is_empty)
    {
        errors.push(proof_issue());
    }

    // jws compact
    match p.jws.as_deref() {
        Some(jws) if is_compact_jws(jws) => {}
        _ => errors.push(proof_issue()),
    }
}

fn is_fragment_ref(s: &str) -> bool {
    s.starts_with('#') && s.len() > 1
}

fn is_compact_jws(s: &str) -> bool {
    use reallyme_jose::api::contract::{
        JoseJwsTransportCharacterPolicy as Characters, JoseJwsTransportFrameBudgets,
        JoseJwsTransportMemberPolicy, JoseJwsTransportPolicy,
    };
    use reallyme_jose::jws::transport::{
        frame_compact_jws_unauthenticated, FrameCompactJwsRequest,
    };

    let Ok(limit) = u64::try_from(s.len()) else {
        return false;
    };
    let member = || {
        JoseJwsTransportMemberPolicy::default()
            .with_characters(Characters::JOSE_JWS_TRANSPORT_CHARACTER_POLICY_BASE64URL_ALPHABET)
    };
    let policy = JoseJwsTransportPolicy::default()
        .with_protected_header(member())
        .with_payload(member())
        .with_signature(member());
    let budgets = JoseJwsTransportFrameBudgets::default().with_max_input_bytes(limit);
    frame_compact_jws_unauthenticated(&FrameCompactJwsRequest {
        compact: s,
        policy: &policy,
        budgets: &budgets,
    })
    .is_ok()
}

#[cfg(test)]
#[path = "data_integrity_proof_tests.rs"]
mod tests;
