// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_crypto::core::Algorithm as CryptoAlgorithm;
use reallyme_crypto::dispatch::sign as dispatch_sign;
use reallyme_crypto::p256::p256_ecdsa_der_to_jose_signature;
use reallyme_did_types::DataIntegrityProof;
use reallyme_ssi_proto::generated::legacy_did_attestation::LegacyDataIntegrityHeader;
use zeroize::Zeroizing;

use super::suite::{join_segments, proof_payload};
use super::{Es256JwsCid2025Error, CRYPTOSUITE};

fn jws_header_b64() -> Result<String, Es256JwsCid2025Error> {
    let header = LegacyDataIntegrityHeader::default().with_alg("ES256".to_owned());
    let bytes = Zeroizing::new(
        serde_json::to_vec(&header).map_err(|_| Es256JwsCid2025Error::BadJwsHeader)?,
    );
    Ok(bytes_to_base64url(&bytes))
}

/// Create a DataIntegrityProof using es256-jws-cid-2025.
///
/// The payload is the exact legacy JSON array `[currentCore, created]`.
pub fn sign_es256_jws_cid_2025(
    current_core: &str,
    secret_key: &[u8],
    verification_method: &str,
    created: &str,
) -> Result<DataIntegrityProof, Es256JwsCid2025Error> {
    let header_b64 = Zeroizing::new(jws_header_b64()?);
    let payload = Zeroizing::new(proof_payload(current_core, created)?);
    let payload_b64 = Zeroizing::new(bytes_to_base64url(&payload));
    let signing_input = join_segments(&[header_b64.as_str(), payload_b64.as_str()])?;

    let der_sig = Zeroizing::new(
        dispatch_sign(CryptoAlgorithm::P256, secret_key, signing_input.as_bytes())
            .map_err(|_| Es256JwsCid2025Error::VerifyFailed)?,
    );

    let raw64 = Zeroizing::new(
        p256_ecdsa_der_to_jose_signature(&der_sig)
            .map_err(|_| Es256JwsCid2025Error::BadSignatureEncoding)?,
    );
    let sig_b64 = Zeroizing::new(bytes_to_base64url(raw64.as_ref()));

    let mut jws = join_segments(&[header_b64.as_str(), payload_b64.as_str(), sig_b64.as_str()])?;

    Ok(DataIntegrityProof {
        proof_type: "DataIntegrityProof".into(),
        cryptosuite: Some(CRYPTOSUITE.into()),
        verification_method: Some(verification_method.into()),
        created: Some(created.into()),
        proof_purpose: Some("assertionMethod".into()),
        jws: Some(core::mem::take(&mut *jws)),
    })
}
