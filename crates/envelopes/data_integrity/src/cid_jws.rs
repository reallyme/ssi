// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use identity_core_primitives::did_multikey::decode_did_multikey;
use identity_core_primitives::{alg_str_to_alg, Algorithm};
use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_crypto::{core::Algorithm as CryptoAlgorithm, dispatch};
use reallyme_did_types::{DIDDocument, DataIntegrityProof};
use reallyme_jose::api::contract::{
    JoseJwsInspectRequest, JoseJwsTransportCharacterPolicy, JoseJwsTransportComposeBudgets,
    JoseJwsTransportFrameBudgets, JoseJwsTransportMemberPolicy, JoseJwsTransportPolicy,
};
use reallyme_jose::jws::inspect_compact_jws;
use reallyme_jose::jws::suites::es256::{sign_es256_jws, verify_es256_jws};
use reallyme_jose::jws::transport::{
    compose_compact_jws_unauthenticated, frame_compact_jws_unauthenticated,
    ComposeCompactJwsRequest, FrameCompactJwsRequest, UnauthenticatedCompactJws,
};
use zeroize::Zeroizing;

use crate::{DataIntegrityCryptosuite, DataIntegrityProofError as Error, DataIntegritySignInput};

// A 29,792-byte signature encodes to 39,723 base64url bytes. The remaining
// budget covers the fixed protected headers and CID payload with room to spare.
const MAX_CID_JWS_BYTES: u32 = 40_960;

struct Suite {
    key: Algorithm,
    algorithm_label: &'static str,
    signature_size: usize,
    slh: Option<CryptoAlgorithm>,
}

impl Suite {
    fn protected_header(&self) -> Result<reallyme_ssi_proto::GuardedBytes, Error> {
        use reallyme_ssi_proto::generated::legacy_json::{
            legacy_json_value::Kind, LegacyJsonMember, LegacyJsonObject, LegacyJsonValue,
        };
        // The CID suites extend the ES256-only attestation profile. Keep
        // admission closed to the suite selected by the caller.
        let algorithm =
            LegacyJsonValue::default().with_kind(Kind::StringValue(self.algorithm_label.into()));
        let mut header = LegacyJsonObject::default();
        header.members.push(
            LegacyJsonMember::default()
                .with_name("alg".to_owned())
                .with_value(algorithm),
        );
        let value = LegacyJsonValue::default().with_kind(Kind::ObjectValue(Box::new(header)));
        identity_core_primitives::encode_json::encode_guarded_json_with_limit(&value, 256)
            .map_err(|_| Error::InvalidInput)
    }
}

impl From<DataIntegrityCryptosuite> for Suite {
    fn from(suite: DataIntegrityCryptosuite) -> Self {
        match suite {
            DataIntegrityCryptosuite::Es256JwsCid2025 => Self {
                key: Algorithm::P256,
                algorithm_label: "ES256",
                signature_size: 64,
                slh: None,
            },
            DataIntegrityCryptosuite::SlhDsaSha2_128sJwsCid2026 => Self {
                key: Algorithm::SlhDsaSha2_128s,
                algorithm_label: "SLH-DSA-SHA2-128s",
                signature_size: 7_856,
                slh: Some(CryptoAlgorithm::SlhDsaSha2_128s),
            },
            DataIntegrityCryptosuite::SlhDsaSha2_256sJwsCid2026 => Self {
                key: Algorithm::SlhDsaSha2_256s,
                algorithm_label:
                    "https://did-me.org/spec/v1/#cryptosuite-slh-dsa-sha2-256s-jws-cid-2026",
                signature_size: 29_792,
                slh: Some(CryptoAlgorithm::SlhDsaSha2_256s),
            },
        }
    }
}

pub(crate) fn verify(suite: DataIntegrityCryptosuite, doc: &DIDDocument) -> Result<(), Error> {
    let proof = doc
        .data_integrity_proof
        .as_ref()
        .ok_or(Error::InvalidInput)?;
    let reference = proof
        .verification_method
        .as_deref()
        .ok_or(Error::InvalidInput)?;
    if proof.proof_type != "DataIntegrityProof"
        || proof.cryptosuite.as_deref() != Some(suite.did_me_label())
        || proof.proof_purpose.as_deref() != Some("assertionMethod")
        || !doc
            .assertion_method
            .iter()
            .any(|allowed| allowed == reference)
    {
        return Err(Error::InvalidInput);
    }
    let mut methods = doc
        .verification_method
        .iter()
        .filter(|method| method.id == reference);
    let method = methods.next().ok_or(Error::InvalidInput)?;
    let suite = Suite::from(suite);
    if methods.next().is_some()
        || method.vm_type != "Multikey"
        || method
            .algorithm
            .as_deref()
            .and_then(|label| alg_str_to_alg(label).ok())
            != Some(suite.key)
    {
        return Err(Error::InvalidInput);
    }
    let key = decode_did_multikey(suite.key, &method.public_key_multibase)
        .map_err(|_| Error::InvalidInput)?;
    let compact = proof.jws.as_deref().ok_or(Error::InvalidInput)?;
    if u32::try_from(compact.len()).map_err(|_| Error::InvalidInput)? > MAX_CID_JWS_BYTES {
        return Err(Error::InvalidInput);
    }
    let request = JoseJwsInspectRequest::default()
        .with_compact(compact.to_owned())
        .with_max_compact_bytes(MAX_CID_JWS_BYTES);
    let inspected = inspect_compact_jws(&request).map_err(|error| {
        Error::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.reason(),
            Error::InvalidInput.into(),
        ))
    })?;
    if inspected.protected_header_json.as_slice() != suite.protected_header()?.as_slice()
        || inspected.payload.as_slice() != doc.current_core.as_bytes()
        || inspected.signature.len() != suite.signature_size
    {
        return Err(Error::InvalidInput);
    }
    if let Some(algorithm) = suite.slh {
        let end = usize::try_from(inspected.signing_input_len).map_err(|_| Error::InvalidInput)?;
        let message = compact.as_bytes().get(..end).ok_or(Error::InvalidInput)?;
        dispatch::verify(algorithm, key.public_key(), message, &inspected.signature)
            .map_err(|error| crypto_failure(error.reason()))
    } else {
        verify_es256_jws(compact, key.public_key()).map_err(|error| {
            Error::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
                error.reason(),
                Error::CryptosuiteFailed.into(),
            ))
        })
    }
}

pub(crate) fn sign(input: &DataIntegritySignInput<'_>) -> Result<DataIntegrityProof, Error> {
    if input.current_core.is_empty()
        || input.secret_key.is_empty()
        || !input.verification_method.starts_with('#')
        || input.verification_method.len() == 1
        || u32::try_from(input.current_core.len()).map_err(|_| Error::InvalidInput)?
            > MAX_CID_JWS_BYTES
    {
        return Err(Error::InvalidInput);
    }
    let suite = Suite::from(input.cryptosuite);
    let jws = if let Some(algorithm) = suite.slh {
        sign_slh(&suite, algorithm, input)?
    } else {
        sign_es256_jws(input.secret_key, input.current_core).map_err(|error| {
            Error::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
                error.reason(),
                Error::CryptosuiteFailed.into(),
            ))
        })?
    };
    Ok(DataIntegrityProof {
        proof_type: "DataIntegrityProof".into(),
        cryptosuite: Some(input.cryptosuite.did_me_label().into()),
        verification_method: Some(input.verification_method.into()),
        proof_purpose: Some("assertionMethod".into()),
        created: (!input.created.is_empty()).then(|| input.created.into()),
        jws: Some(jws),
    })
}

fn sign_slh(
    suite: &Suite,
    algorithm: CryptoAlgorithm,
    input: &DataIntegritySignInput<'_>,
) -> Result<String, Error> {
    let header = Zeroizing::new(bytes_to_base64url(suite.protected_header()?.as_slice()));
    let payload = Zeroizing::new(bytes_to_base64url(input.current_core.as_bytes()));
    let member = || {
        JoseJwsTransportMemberPolicy::default().with_characters(
            JoseJwsTransportCharacterPolicy::JOSE_JWS_TRANSPORT_CHARACTER_POLICY_BASE64URL_ALPHABET,
        )
    };
    let mut policy = JoseJwsTransportPolicy::default()
        .with_protected_header(member())
        .with_payload(member())
        .with_signature(member().with_allow_empty(true));
    let draft = compose(&header, &payload, "", &policy)?;
    let budgets =
        JoseJwsTransportFrameBudgets::default().with_max_input_bytes(u64::from(MAX_CID_JWS_BYTES));
    // JOSE supplies the exact signing input before the signature is inserted.
    let frame = frame_compact_jws_unauthenticated(&FrameCompactJwsRequest {
        compact: draft.as_str(),
        policy: &policy,
        budgets: &budgets,
    })
    .map_err(|error| {
        Error::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.stack_reason(),
            Error::InvalidInput.into(),
        ))
    })?;
    let signature = Zeroizing::new(
        dispatch::sign(
            algorithm,
            input.secret_key,
            frame.signing_input().as_bytes(),
        )
        .map_err(|error| crypto_failure(error.reason()))?,
    );
    if signature.len() != suite.signature_size {
        return Err(Error::CryptosuiteFailed);
    }
    let encoded = Zeroizing::new(bytes_to_base64url(&signature));
    policy = policy.with_signature(member());
    let mut compact = compose(&header, &payload, &encoded, &policy)?.into_zeroizing();
    Ok(core::mem::take(&mut *compact))
}

fn compose(
    header: &str,
    payload: &str,
    signature: &str,
    policy: &JoseJwsTransportPolicy,
) -> Result<UnauthenticatedCompactJws, Error> {
    let budgets = JoseJwsTransportComposeBudgets::default()
        .with_max_input_bytes(u64::from(MAX_CID_JWS_BYTES))
        .with_max_output_bytes(u64::from(MAX_CID_JWS_BYTES));
    compose_compact_jws_unauthenticated(&ComposeCompactJwsRequest {
        protected_header: header,
        payload,
        signature,
        policy,
        budgets: &budgets,
    })
    .map_err(|error| {
        Error::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.stack_reason(),
            Error::InvalidInput.into(),
        ))
    })
}

fn crypto_failure(reason: reallyme_crypto::core::CryptoErrorReason) -> Error {
    Error::Upstream(
        reallyme_ssi_proto::upstream_failure::UpstreamFailure::crypto(
            reason,
            Error::CryptosuiteFailed.into(),
        ),
    )
}
