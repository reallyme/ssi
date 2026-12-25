// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_did_types::DataIntegrityProof as JsonProof;
use reallyme_ssi_proto::generated::proto::meid::did::v1::DataIntegrityProof as PbProof;

include!("generated/data_integrity_proof_operations_api.rs");

fn di_proof_to_proto_impl(p: &JsonProof) -> PbProof {
    PbProof {
        r#type: p.proof_type.clone().into(),
        cryptosuite: option_or_empty(&p.cryptosuite),
        verification_method: option_or_empty(&p.verification_method),
        created: option_or_empty(&p.created),
        cose_sign1: None,
        jws: option_or_empty(&p.jws),
        proof_purpose: option_or_empty(&p.proof_purpose),
    }
}

fn di_proof_from_proto_impl(p: &PbProof) -> Result<JsonProof, crate::did::DidProtoCodecError> {
    // The JSON model cannot carry a COSE envelope. Never discard a proof
    // when converting an authenticated protobuf document.
    if p.cose_sign1.is_some() {
        return Err(crate::did::DidProtoCodecError::UnsupportedProof);
    }
    Ok(JsonProof {
        proof_type: p.r#type.as_ref().to_owned(),
        cryptosuite: non_empty(&p.cryptosuite),
        verification_method: non_empty(&p.verification_method),
        created: non_empty(&p.created),
        jws: non_empty(&p.jws),
        proof_purpose: non_empty(&p.proof_purpose),
    })
}

fn non_empty(value: &str) -> Option<String> {
    if value.is_empty() {
        None
    } else {
        Some(value.to_owned())
    }
}

fn option_or_empty(value: &Option<String>) -> reallyme_ssi_proto::GuardedJsonString {
    value.clone().unwrap_or_default().into()
}
