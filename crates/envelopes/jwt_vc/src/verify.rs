// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_crypto::jwk::Jwk;
use reallyme_jose::jwt::{
    decode_verify_jwt_signature_only_with_header_validation, JwtHeaderValidationOptions,
};
use reallyme_ssi_proto::generated::legacy_credential::LegacyJwtVcPayload;
use reallyme_ssi_proto::GuardedBytes;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::validate_temporal::{validate_jwt_vc_temporal_claims, validate_verification_options};
use crate::claims::decode_validated_credential_bytes;
use crate::{JwtVcEnvelopeError, JwtVcPayload};

// `vc+jwt` is the canonical type emitted by this crate. Legacy VC-JWT
// deployments commonly used the generic `JWT` value, so verification retains
// that compatibility value. This does not make the verifier generic: `typ` is
// still mandatory, and the signed claims must decode into and satisfy the
// required `JwtVcPayload` profile before credential bytes are returned.
const JWT_VC_TYP_VALUES: &[&str] = &["vc+jwt", "JWT"];

include!("generated/verify_models_api.rs");

include!("generated/verify_methods_api.rs");

impl VerifiedJwtVc {
    const fn payload_impl(&self) -> &JwtVcPayload {
        &self.payload
    }

    fn credential_cbor_impl(&self) -> &[u8] {
        &self.credential_cbor
    }

    fn credential_proto_impl(&self) -> Option<&[u8]> {
        self.credential_proto.as_deref()
    }
}

impl core::fmt::Debug for VerifiedJwtVc {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("VerifiedJwtVc")
            .field("payload", &"<redacted>")
            .field("credential_cbor", &"<redacted>")
            .field("credential_proto", &"<redacted>")
            .finish()
    }
}

include!("generated/verify_result_api.rs");

include!("generated/verify_operations_api.rs");

fn verify_jwt_vc_impl(
    jwt: &str,
    issuer_jwk: &Jwk,
    issuer_public_key: &[u8],
    options: &JwtVcVerificationOptions,
) -> Result<VerifiedJwtVc, JwtVcEnvelopeError> {
    validate_verification_options(options)?;

    let record: LegacyJwtVcPayload = decode_verify_jwt_signature_only_with_header_validation(
        jwt,
        issuer_jwk,
        issuer_public_key,
        &JwtHeaderValidationOptions::new(false, false, JWT_VC_TYP_VALUES),
    )?;
    let payload = JwtVcPayload::from(record);
    let decoded = decode_validated_credential_bytes(&payload)?;
    validate_jwt_vc_temporal_claims(&payload, options)?;

    Ok(VerifiedJwtVc {
        payload,
        credential_cbor: decoded.credential_cbor,
        credential_proto: decoded.credential_proto,
    })
}
