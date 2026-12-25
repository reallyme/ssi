// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa_types::sensitive::{__buffa::oneof::value::Kind as JwkValueKind, Value as JwkValue};
use reallyme_crypto::jwk::{proto_options::ProtectedJwk, AkpJwk, EcJwk, Jwk, OkpJwk};
use reallyme_ssi_proto::generated::proto::identity::credential::v1::PublicJwkAdmission;

const MAX_JWK_KEY_OPERATIONS: usize = 8;

fn invalid_public_jwk() -> ClaimsError {
    ClaimsError::InvalidInput(ClaimsInvalidReason::InvalidCommitmentMaterial)
}

fn parse_public_jwk(value: &[u8]) -> Result<PublicJwkAdmission, ClaimsError> {
    if value.is_empty() || value.len() > MAX_PUBLIC_KEY_MATERIAL_BYTES {
        return Err(invalid_public_jwk());
    }
    // Generated fields own their guards before decoding starts. Unknown and
    // duplicate members fail closed without a native JSON map or round trip.
    buffa::DecodeOptions::default().with_max_message_size(MAX_PUBLIC_KEY_MATERIAL_BYTES).decode_json_from_slice(value).map_err(|_| invalid_public_jwk())
}

fn jwk_required_text(value: Option<&JwkValue>) -> Result<&str, ClaimsError> {
    match value.and_then(|value| value.kind.as_ref()) {
        Some(JwkValueKind::StringValue(value)) => Ok(value.as_ref()),
        _ => Err(invalid_public_jwk()),
    }
}

fn jwk_optional_text(value: Option<&JwkValue>) -> Result<Option<&str>, ClaimsError> {
    match value.and_then(|value| value.kind.as_ref()) {
        None | Some(JwkValueKind::NullValue(_)) => Ok(None),
        Some(JwkValueKind::StringValue(value)) => Ok(Some(value.as_ref())),
        _ => Err(invalid_public_jwk()),
    }
}

fn protected_public_jwk(value: &PublicJwkAdmission) -> Result<ProtectedJwk, ClaimsError> {
    let kty = jwk_required_text(value.kty.as_option())?;
    let usage = jwk_optional_text(value.r#use.as_option())?;
    let kid = jwk_optional_text(value.kid.as_option())?;
    // Validate every borrowed field before allocating the native adapter.
    // Ownership then transfers immediately to the shared protected JWK owner,
    // including if the shared key/profile validation fails.
    let native = match kty {
        "EC" => {
            let crv = jwk_required_text(value.crv.as_option())?;
            let x = jwk_required_text(value.x.as_option())?;
            let y = jwk_required_text(value.y.as_option())?;
            let alg = jwk_optional_text(value.alg.as_option())?;
            Jwk::Ec(EcJwk {
                kty: kty.to_owned(), crv: crv.to_owned(), x: x.to_owned(), y: y.to_owned(),
                alg: alg.map(str::to_owned), use_: usage.map(str::to_owned), kid: kid.map(str::to_owned),
            })
        }
        "OKP" => {
            let crv = jwk_required_text(value.crv.as_option())?;
            let x = jwk_required_text(value.x.as_option())?;
            let alg = jwk_optional_text(value.alg.as_option())?;
            Jwk::Okp(OkpJwk {
                kty: kty.to_owned(), crv: crv.to_owned(), x: x.to_owned(),
                alg: alg.map(str::to_owned), use_: usage.map(str::to_owned), kid: kid.map(str::to_owned),
            })
        }
        "AKP" => {
            let alg = jwk_required_text(value.alg.as_option())?;
            let public_key = jwk_required_text(public_key_member(value))?;
            Jwk::Akp(AkpJwk {
                kty: kty.to_owned(), alg: alg.to_owned(), public_key: public_key.to_owned(),
                use_: usage.map(str::to_owned), kid: kid.map(str::to_owned),
            })
        }
        _ => return Err(invalid_public_jwk()),
    };
    ProtectedJwk::try_from(native).map_err(|_| invalid_public_jwk())
}

fn valid_jwk_key_operations(algorithm: CredentialAlgorithm, operations: Option<&JwkValue>) -> bool {
    let Some(operations) = operations else { return true; };
    let Some(JwkValueKind::ListValue(operations)) = operations.kind.as_ref() else { return false; };
    if operations.values.is_empty() || operations.values.len() > MAX_JWK_KEY_OPERATIONS {
        return false;
    }
    let mut seen = BTreeSet::new();
    operations.values.iter().all(|operation| {
        let Ok(operation) = jwk_required_text(Some(operation)) else { return false; };
        seen.insert(operation) && match algorithm {
            CredentialAlgorithm::Ed25519 | CredentialAlgorithm::P256
            | CredentialAlgorithm::Secp256k1 | CredentialAlgorithm::Es256kRecovery
            | CredentialAlgorithm::MlDsa44 | CredentialAlgorithm::MlDsa65
            | CredentialAlgorithm::MlDsa87
            | CredentialAlgorithm::SlhDsaSha2128s
            | CredentialAlgorithm::SlhDsaSha2128f
            | CredentialAlgorithm::SlhDsaSha2192s
            | CredentialAlgorithm::SlhDsaSha2192f
            | CredentialAlgorithm::SlhDsaSha2256s
            | CredentialAlgorithm::SlhDsaSha2256f => operation == "verify",
            CredentialAlgorithm::X25519 => operation == "deriveKey" || operation == "deriveBits",
            CredentialAlgorithm::MlKem768 | CredentialAlgorithm::MlKem1024 => operation == "encapsulateKey",
            CredentialAlgorithm::Unspecified => false,
        }
    })
}

include!("generated/section_03_jwk_fields_api.rs");
