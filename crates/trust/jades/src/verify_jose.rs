// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    AuthenticatedCompactJws, CompactJwsVerificationError, CompactJwsVerificationErrorReason,
    CompactJwsVerifier, JadesErrorReason, JadesSignatureAlgorithm, JadesVerificationKey,
};

/// Verifies supported JAdES signatures through the shared JOSE suites.
pub struct JoseJadesVerifier;

impl CompactJwsVerifier for JoseJadesVerifier {
    fn verify(
        &self,
        compact: &str,
        algorithm: JadesSignatureAlgorithm,
        key: JadesVerificationKey<'_>,
    ) -> Result<AuthenticatedCompactJws, CompactJwsVerificationError> {
        let authenticated = match (algorithm, key) {
            (JadesSignatureAlgorithm::Es256, JadesVerificationKey::P256Sec1(public_key)) => {
                reallyme_jose::jws::suites::es256::verify_es256_jws_and_decode_authenticated_parts(
                    compact, public_key,
                )
                .map_err(|error| invalid_jws_signature(error.reason()))?
            }
            (JadesSignatureAlgorithm::EdDsa, JadesVerificationKey::Ed25519(public_key)) => {
                reallyme_jose::jws::suites::eddsa::verify_eddsa_jws_and_decode_authenticated_parts(
                    compact, public_key,
                )
                .map_err(|error| invalid_jws_signature(error.reason()))?
            }
            _ => {
                return Err(CompactJwsVerificationError::new(
                    CompactJwsVerificationErrorReason::UnsupportedAlgorithm,
                ));
            }
        };
        let (protected_header, payload) = authenticated.into_parts();
        Ok(AuthenticatedCompactJws::new(protected_header, payload))
    }
}

fn invalid_jws_signature(
    reason: reallyme_ssi_proto::upstream_failure::JoseErrorReason,
) -> CompactJwsVerificationError {
    CompactJwsVerificationError::with_upstream(
        CompactJwsVerificationErrorReason::InvalidSignature,
        reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            reason,
            JadesErrorReason::InvalidSignature.into(),
        ),
    )
}

#[cfg(test)]
#[path = "verify_jose_tests.rs"]
mod tests;
