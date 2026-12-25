// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::multikey::parse_multikey;
use reallyme_did_types::{DIDDocument, VerificationMethod};
use reallyme_jose::{
    api::contract::{JoseErrorReason, JoseJwsInspectRequest},
    jws::suites::es256::{verify_es256_jws, JwsEs256Error},
    jws::{inspect_compact_jws, MAX_COMPACT_JWS_BYTES},
};
use reallyme_ssi_proto::generated::legacy_did_attestation::LegacyDataIntegrityHeader;
use zeroize::Zeroizing;

use super::suite::proof_payload;
use super::{Es256JwsCid2025Error, CRYPTOSUITE};

include!("generated/verify_operations_api.rs");

fn verify_es256_jws_cid_2025_impl(doc: &DIDDocument) -> Result<(), Es256JwsCid2025Error> {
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

    if jws.len() > MAX_COMPACT_JWS_BYTES {
        return Err(Es256JwsCid2025Error::MalformedJws);
    }
    let inspected =
        inspect_compact_jws(&JoseJwsInspectRequest::default().with_compact(jws.to_owned()))
            .map_err(|error| {
                let context = match error.reason() {
                    JoseErrorReason::JwsBadHeaderBase64 | JoseErrorReason::JwsBadPayloadBase64 => {
                        Es256JwsCid2025Error::BadJwsHeader
                    }
                    JoseErrorReason::JwsBadSignatureBase64 => {
                        Es256JwsCid2025Error::BadSignatureEncoding
                    }
                    _ => Es256JwsCid2025Error::MalformedJws,
                };
                Es256JwsCid2025Error::Upstream(
                    reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
                        error.reason(),
                        context.into(),
                    ),
                )
            })?;
    let header_bytes = inspected.protected_header_json.as_slice();
    identity_core_primitives::validate_json::validate_json(header_bytes)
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
    let header: LegacyDataIntegrityHeader = buffa::DecodeOptions::new()
        .decode_json_from_slice(header_bytes)
        .map_err(|_| Es256JwsCid2025Error::BadJwsHeader)?;
    if header.alg != reallyme_ssi_proto::generated::legacy_did_attestation::DataIntegrityAlgorithm::DATA_INTEGRITY_ALGORITHM_ES256_JSON_NAME {
        return Err(Es256JwsCid2025Error::BadJwsHeader);
    }

    let expected_payload = Zeroizing::new(proof_payload(&doc.current_core, created)?);
    if inspected.payload.as_slice() != expected_payload.as_slice() {
        return Err(Es256JwsCid2025Error::PayloadMismatch);
    }
    verify_es256_jws(jws, parsed.public_key()).map_err(|error| {
        let context = match error {
            JwsEs256Error::BadHeaderBase64
            | JwsEs256Error::BadHeaderUtf8
            | JwsEs256Error::BadPayloadBase64
            | JwsEs256Error::HeaderMismatch => Es256JwsCid2025Error::BadJwsHeader,
            JwsEs256Error::BadSignatureBase64 | JwsEs256Error::BadRawSignature => {
                Es256JwsCid2025Error::BadSignatureEncoding
            }
            JwsEs256Error::InvalidCompactEncoding
            | JwsEs256Error::LengthOverflow
            | JwsEs256Error::InputTooLarge => Es256JwsCid2025Error::MalformedJws,
            _ => Es256JwsCid2025Error::VerifyFailed,
        };
        Es256JwsCid2025Error::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.reason(),
            context.into(),
        ))
    })?;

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
