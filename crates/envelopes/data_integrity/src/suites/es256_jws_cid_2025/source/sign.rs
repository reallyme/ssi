// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_did_types::DataIntegrityProof;
use reallyme_jose::jws::suites::es256::{sign_es256_jws, JwsEs256Error};
use zeroize::Zeroizing;

use super::suite::proof_payload;
use super::{Es256JwsCid2025Error, CRYPTOSUITE};

/// Create a DataIntegrityProof using es256-jws-cid-2025.
///
/// The payload is the exact legacy JSON array `[currentCore, created]`.
pub fn sign_es256_jws_cid_2025(
    current_core: &str,
    secret_key: &[u8],
    verification_method: &str,
    created: &str,
) -> Result<DataIntegrityProof, Es256JwsCid2025Error> {
    let payload = Zeroizing::new(proof_payload(current_core, created)?);
    let payload_text =
        core::str::from_utf8(&payload).map_err(|_| Es256JwsCid2025Error::InvalidInput)?;
    let mut jws = Zeroizing::new(sign_es256_jws(secret_key, payload_text).map_err(|error| {
        let context = match error {
            JwsEs256Error::BadDerSignature => Es256JwsCid2025Error::BadSignatureEncoding,
            JwsEs256Error::InputTooLarge | JwsEs256Error::LengthOverflow => {
                Es256JwsCid2025Error::InvalidInput
            }
            _ => Es256JwsCid2025Error::SignFailed,
        };
        Es256JwsCid2025Error::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            error.reason(),
            context.into(),
        ))
    })?);

    Ok(DataIntegrityProof {
        proof_type: "DataIntegrityProof".into(),
        cryptosuite: Some(CRYPTOSUITE.into()),
        verification_method: Some(verification_method.into()),
        created: Some(created.into()),
        proof_purpose: Some("assertionMethod".into()),
        jws: Some(core::mem::take(&mut *jws)),
    })
}

#[cfg(test)]
#[path = "sign_tests.rs"]
mod tests;
