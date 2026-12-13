// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Sign the SD-JWT VC and status publication for a synthetic QEAA fixture.

use std::{env, fs, path::Path};

use envelopes_x509::{
    certificate_subject_public_key_info, parse_cert_pem, SubjectPublicKeyAlgorithm,
};
use identity_credential_status_core::{
    build_token_status_list_payload, issue_token_status_list_jwt, TokenStatusBits,
    TokenStatusListClaims, TokenStatusListProfile,
};
use reallyme_crypto::{
    jwk::{p256_public_key_to_jwk, Jwk, JwkOptions},
    p256::{
        compress_public_key, compressed_public_key_from_private_key, generate_p256_keypair,
        private_key_from_pem,
    },
};
use reallyme_jose::{
    api::contract::{
        JoseExternalJwsAlgorithm, JoseJwsEncodeX509ProtectedHeaderRequest,
        JoseJwsSignWithProviderRequest,
    },
    jws::{
        encode_x509_protected_header, sign_compact_jws_with_provider,
        suites::es256::sign_p256_jose_prehash,
    },
    wire::JoseWireError,
};
use reallyme_sd_jwt::{
    create_object_property_disclosure, digest_disclosure, serialize_sd_jwt_compact,
    SdJwtHashAlgorithm,
};
use reallyme_ssi_proto::generated::legacy_credential::{
    SdJwtConfirmation, SdJwtVcRegisteredClaims, SdJwtVcStatusClaim, SdJwtVcTokenStatusListReference,
};
use serde_json::Value;
use thiserror::Error;
use zeroize::Zeroizing;

const ISSUER: &str = "https://issuer.example.test/qeaa";
const VCT: &str = "urn:example:synthetic:qeaa";
const STATUS_URI: &str = "https://issuer.example.test/qeaa/status/1";
const ISSUED_AT_UNIX: u64 = 1_799_999_940;
const EXPIRES_AT_UNIX: u64 = 1_800_000_300;

#[derive(Debug, Error)]
enum FixtureError {
    #[error("expected the temporary fixture directory")]
    Arguments,
    #[error("failed to read temporary issuer inputs")]
    Input,
    #[error("the synthetic certificate and signing key must be the same P-256 key")]
    IssuerKey,
    #[error("failed to generate a synthetic proof or status key")]
    KeyGeneration,
    #[error("failed to encode a synthetic disclosure or credential")]
    Credential,
    #[error("failed to sign the fixture credential")]
    Signature,
    #[error("failed to issue the fixture status list")]
    Status,
    #[error("failed to write public fixture material")]
    Output,
}

impl From<JoseWireError> for FixtureError {
    fn from(_: JoseWireError) -> Self {
        Self::Signature
    }
}

fn main() -> Result<(), FixtureError> {
    let mut positional = env::args_os().skip(1);
    let directory = positional.next().ok_or(FixtureError::Arguments)?;
    if positional.next().is_some() {
        return Err(FixtureError::Arguments);
    }
    generate(Path::new(&directory))
}

fn generate(directory: &Path) -> Result<(), FixtureError> {
    let key_pem = Zeroizing::new(
        fs::read_to_string(directory.join("qeaa-issuer.key")).map_err(|_| FixtureError::Input)?,
    );
    let issuer_key = private_key_from_pem(&key_pem).map_err(|_| FixtureError::IssuerKey)?;
    let leaf_pem = fs::read(directory.join("qeaa-issuer.pem")).map_err(|_| FixtureError::Input)?;
    let leaf = parse_cert_pem(&leaf_pem).map_err(|_| FixtureError::IssuerKey)?;
    let certified_key =
        certificate_subject_public_key_info(&leaf.der).map_err(|_| FixtureError::IssuerKey)?;
    let issuer_public =
        compressed_public_key_from_private_key(&issuer_key).map_err(|_| FixtureError::IssuerKey)?;
    if certified_key.algorithm != SubjectPublicKeyAlgorithm::P256 {
        return Err(FixtureError::IssuerKey);
    }
    if certified_key.public_key.as_slice() != issuer_public.as_slice()
        && compress_public_key(&certified_key.public_key).map_err(|_| FixtureError::IssuerKey)?
            != issuer_public
    {
        return Err(FixtureError::IssuerKey);
    }

    let (holder_public, _) = generate_p256_keypair().map_err(|_| FixtureError::KeyGeneration)?;
    let (status_public, status_key) =
        generate_p256_keypair().map_err(|_| FixtureError::KeyGeneration)?;
    let credential = sign_credential(
        &leaf.der,
        issuer_key.as_slice(),
        &public_jwk(&holder_public)?,
    )?;
    let status_list = TokenStatusListClaims {
        profile: TokenStatusListProfile::IetfDraft21,
        sub: STATUS_URI.to_owned(),
        iat: ISSUED_AT_UNIX,
        exp: Some(EXPIRES_AT_UNIX),
        ttl: None,
        status_list: build_token_status_list_payload(&[0], TokenStatusBits::One, None)
            .map_err(|_| FixtureError::Status)?,
    };
    let status_jwk = p256_public_key_to_jwk(
        &status_public,
        JwkOptions {
            alg: true,
            use_sig: true,
            ..JwkOptions::default()
        },
    )
    .map(Jwk::Ec)
    .map_err(|_| FixtureError::KeyGeneration)?;
    let status_jwt = issue_token_status_list_jwt(&status_list, &status_jwk, &status_key)
        .map_err(|_| FixtureError::Status)?;

    for (name, bytes) in [
        ("qeaa-credential.sd-jwt", credential.as_bytes()),
        ("holder-public-key.sec1", holder_public.as_slice()),
        ("status-list.jwt", status_jwt.as_bytes()),
        ("status-public-key.sec1", status_public.as_slice()),
    ] {
        fs::write(directory.join(name), bytes).map_err(|_| FixtureError::Output)?;
    }
    Ok(())
}

fn public_jwk(public_key: &[u8]) -> Result<Jwk, FixtureError> {
    p256_public_key_to_jwk(public_key, JwkOptions::default())
        .map(Jwk::Ec)
        .map_err(|_| FixtureError::KeyGeneration)
}

fn sign_credential(
    leaf_der: &[u8],
    issuer_key: &[u8],
    holder: &Jwk,
) -> Result<String, FixtureError> {
    let disclosure = create_object_property_disclosure(
        "MDEyMzQ1Njc4OWFiY2RlZg",
        "given_name",
        Value::String("Synthetic".to_owned()),
    )
    .map_err(|_| FixtureError::Credential)?;
    let digest = digest_disclosure(disclosure.encoded(), SdJwtHashAlgorithm::Sha256)
        .map_err(|_| FixtureError::Credential)?;
    let confirmation = SdJwtConfirmation {
        jwk: serde_json::to_vec(holder)
            .map_err(|_| FixtureError::Credential)?
            .into(),
    };
    let status = SdJwtVcStatusClaim {
        status_list: SdJwtVcTokenStatusListReference::default()
            .with_uri(STATUS_URI)
            .with_idx(0)
            .into(),
    };
    let registered = SdJwtVcRegisteredClaims::default()
        .with_iss(ISSUER)
        .with_vct(VCT)
        .with_iat(ISSUED_AT_UNIX)
        .with_nbf(ISSUED_AT_UNIX)
        .with_exp(EXPIRES_AT_UNIX)
        .with_cnf(confirmation)
        .with_status(status);
    let mut payload = serde_json::to_value(&registered).map_err(|_| FixtureError::Credential)?;
    // RFC 9901 uses SHA-256 by default when _sd_alg is absent.
    payload
        .as_object_mut()
        .ok_or(FixtureError::Credential)?
        .insert("_sd".to_owned(), Value::Array(vec![Value::String(digest)]));
    let claims = serde_json::to_vec(&payload).map_err(|_| FixtureError::Credential)?;
    let algorithm = JoseExternalJwsAlgorithm::Es256;
    let header = encode_x509_protected_header(
        &JoseJwsEncodeX509ProtectedHeaderRequest::default()
            .with_algorithm(algorithm)
            .with_typ("dc+sd-jwt")
            .with_certificate_chain_der(vec![leaf_der.into()]),
    )?;
    let request = JoseJwsSignWithProviderRequest::default()
        .with_algorithm(algorithm)
        .with_protected_header_json(header.protected_header_json.as_slice())
        .with_payload(claims);
    let signed = sign_compact_jws_with_provider(&request, |_, signing_input| {
        let signature = sign_p256_jose_prehash(issuer_key, signing_input)
            .map_err(|_| FixtureError::Signature)?;
        Ok::<_, FixtureError>(Zeroizing::new(signature.to_vec()))
    })?;
    serialize_sd_jwt_compact(signed.compact.as_str(), &[disclosure.encoded().to_owned()])
        .map_err(|_| FixtureError::Credential)
}
