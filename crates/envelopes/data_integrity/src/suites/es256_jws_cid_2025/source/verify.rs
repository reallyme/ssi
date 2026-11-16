// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::base64url::base64url_bytes_to_bytes;
use reallyme_codec::multikey::parse_multikey;
use reallyme_crypto::core::Algorithm as CryptoAlgorithm;
use reallyme_crypto::dispatch::verify as dispatch_verify;
use reallyme_crypto::p256::p256_ecdsa_jose_signature_to_der;
use reallyme_did_types::{DIDDocument, VerificationMethod};
use reallyme_ssi_proto::generated::legacy_did_attestation::LegacyDataIntegrityHeader;
use zeroize::Zeroizing;

use super::suite::{join_segments, proof_payload};
use super::{Es256JwsCid2025Error, CRYPTOSUITE};

/// Verify an es256-jws-cid-2025 DataIntegrityProof on a DIDDocument.
pub fn verify_es256_jws_cid_2025(doc: &DIDDocument) -> Result<(), Es256JwsCid2025Error> {
    let proof = doc
        .data_integrity_proof
        .as_ref()
        .ok_or(Es256JwsCid2025Error::InvalidInput)?;

    if proof.proof_type != "DataIntegrityProof" {
        return Err(Es256JwsCid2025Error::BadProofType);
    }
    if proof.cryptosuite.as_deref() != Some(CRYPTOSUITE) {
        return Err(Es256JwsCid2025Error::BadCryptosuite);
    }
    if proof.proof_purpose.as_deref() != Some("assertionMethod") {
        return Err(Es256JwsCid2025Error::InvalidInput);
    }

    let vm_ref = proof
        .verification_method
        .as_deref()
        .ok_or(Es256JwsCid2025Error::MissingVerificationMethod)?;

    let jws = proof
        .jws
        .as_deref()
        .ok_or(Es256JwsCid2025Error::MissingJws)?;
    let created = proof
        .created
        .as_deref()
        .ok_or(Es256JwsCid2025Error::InvalidInput)?;

    let vm = resolve_assertion_method(&doc.assertion_method, &doc.verification_method, vm_ref)?;

    let parsed = parse_multikey(&vm.public_key_multibase)
        .map_err(|_| Es256JwsCid2025Error::InvalidMultikey)?;

    if parsed.algorithm_name() != "P-256" {
        return Err(Es256JwsCid2025Error::WrongAlgorithm);
    }

    let mut parts = jws.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Es256JwsCid2025Error::MalformedJws);
    };

    let header_bytes = Zeroizing::new(
        base64url_bytes_to_bytes(h.as_bytes()).map_err(|_| Es256JwsCid2025Error::BadJwsHeader)?,
    );
    identity_core_primitives::validate_json::validate_json(&header_bytes)
        .map_err(|_| Es256JwsCid2025Error::BadJwsHeader)?;
    // The old verifier requires an object; Serde structs also admit positional
    // arrays, so retain object admission before the generated field decoder.
    if header_bytes
        .iter()
        .copied()
        .find(|byte| !byte.is_ascii_whitespace())
        != Some(b'{')
    {
        return Err(Es256JwsCid2025Error::BadJwsHeader);
    }
    let header: LegacyDataIntegrityHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| Es256JwsCid2025Error::BadJwsHeader)?;
    if header.alg != "ES256" {
        return Err(Es256JwsCid2025Error::BadJwsHeader);
    }

    let payload_bytes = Zeroizing::new(
        base64url_bytes_to_bytes(p.as_bytes()).map_err(|_| Es256JwsCid2025Error::BadJwsHeader)?,
    );
    let expected_payload = Zeroizing::new(proof_payload(&doc.current_core, created)?);
    if payload_bytes != expected_payload {
        return Err(Es256JwsCid2025Error::PayloadMismatch);
    }

    let raw_sig = Zeroizing::new(
        base64url_bytes_to_bytes(s.as_bytes())
            .map_err(|_| Es256JwsCid2025Error::BadSignatureEncoding)?,
    );
    let der_sig = Zeroizing::new(
        p256_ecdsa_jose_signature_to_der(&raw_sig)
            .map_err(|_| Es256JwsCid2025Error::BadSignatureEncoding)?,
    );

    let signing_input = join_segments(&[h, p])?;

    dispatch_verify(
        CryptoAlgorithm::P256,
        parsed.public_key(),
        signing_input.as_bytes(),
        &der_sig,
    )
    .map_err(|_| Es256JwsCid2025Error::VerifyFailed)?;

    Ok(())
}

fn resolve_assertion_method<'a>(
    assertions: &[String],
    methods: &'a [VerificationMethod],
    reference: &str,
) -> Result<&'a VerificationMethod, Es256JwsCid2025Error> {
    if !assertions.iter().any(|id| id == reference) {
        return Err(Es256JwsCid2025Error::VerificationMethodNotAllowed);
    }
    methods
        .iter()
        .find(|method| method.id == reference)
        .ok_or(Es256JwsCid2025Error::VerificationMethodNotFound)
}

#[cfg(kani)]
#[path = "verify_proof_tests.rs"]
mod proof_tests;
