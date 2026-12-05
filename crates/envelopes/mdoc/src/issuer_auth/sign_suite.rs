// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use ciborium::value::Value;
use envelopes_x509::{certificate_subject_public_key_info, SubjectPublicKeyAlgorithm};
use reallyme_cose::containers::{
    sign_container, ContainerLimits, ContainerSignRequest, CryptoVerificationKey, SigningContent,
};
use reallyme_cose::limits::{
    MAX_COSE_X5CHAIN_CERTIFICATES, MAX_COSE_X5CHAIN_CERTIFICATE_BYTES, MAX_COSE_X5CHAIN_TOTAL_BYTES,
};
use reallyme_crypto::sha2;
use zeroize::Zeroizing;

use super::{suite_policy, CoseX5ChainIssuerAuthSigner, MdocIssuerAuthenticationSuite};
use crate::cbor::{encode_value_to_bytes, ZeroizingCborValue};
use crate::signing_provider::MessageSigner;
use crate::{MdocEnvelopeError, MdocValidationProfile};

const ALGORITHM_HEADER: u8 = 1;
const KEY_ID_HEADER: u8 = 4;
const X5CHAIN_HEADER: u8 = 33;

pub(super) fn validate_ml_dsa_key(
    signer: &CoseX5ChainIssuerAuthSigner<'_>,
    leaf_algorithm: SubjectPublicKeyAlgorithm,
) -> Result<(), MdocEnvelopeError> {
    // Bound the path before parsing or copying any of its certificates.
    validate_chain_bounds(signer.x5chain_der)?;
    let invalid = MdocEnvelopeError::Signing;
    let certificate = signer.x5chain_der.first().ok_or(invalid)?;
    let leaf = certificate_subject_public_key_info(certificate)
        .map_err(|error| MdocEnvelopeError::from_component(error, invalid))?;
    if leaf.algorithm != leaf_algorithm {
        return Err(invalid);
    }
    // IssuerAuth carries an unprotected certificate chain. Only issue when
    // the selected signing key is the exact key certified in the leaf.
    let algorithm = signer.algorithm.crypto_algorithm().map_err(|_| invalid)?;
    let (public, _secret) =
        reallyme_crypto::dispatch::derive_keypair(algorithm, signer.private_key)
            .map_err(|error| MdocEnvelopeError::from_component(error, invalid))?;
    let public = Zeroizing::new(public);
    if !reallyme_crypto::operations::constant_time::equal(&public, &leaf.public_key) {
        return Err(invalid);
    }
    Ok(())
}

fn validate_chain_bounds(chain: &[Vec<u8>]) -> Result<(), MdocEnvelopeError> {
    if chain.is_empty() || chain.len() > MAX_COSE_X5CHAIN_CERTIFICATES {
        return Err(MdocEnvelopeError::Signing);
    }
    let mut total = 0_usize;
    for certificate in chain {
        total = total
            .checked_add(certificate.len())
            .ok_or(MdocEnvelopeError::Signing)?;
        if certificate.is_empty()
            || certificate.len() > MAX_COSE_X5CHAIN_CERTIFICATE_BYTES
            || total > MAX_COSE_X5CHAIN_TOTAL_BYTES
        {
            return Err(MdocEnvelopeError::Signing);
        }
    }
    Ok(())
}

pub(super) fn sign(
    signer: &CoseX5ChainIssuerAuthSigner<'_>,
    payload: &[u8],
) -> Result<Vec<u8>, MdocEnvelopeError> {
    let limits = ContainerLimits::default();
    if payload.len() > limits.payload_bytes
        || signer
            .kid
            .is_some_and(|kid| kid.len() > limits.encoded_bytes)
    {
        return Err(MdocEnvelopeError::Signing);
    }
    validate_chain_bounds(signer.x5chain_der)?;
    let selected = suite_policy::suite_from_registration(signer.algorithm.identifier())
        .ok_or(MdocEnvelopeError::Signing)?;
    let suite = suite_policy::cose_suite(selected)?;
    let leaf = signer
        .x5chain_der
        .first()
        .ok_or(MdocEnvelopeError::Signing)?;
    let subject_key = certificate_subject_public_key_info(leaf)
        .map_err(|source| MdocEnvelopeError::from_component(source, MdocEnvelopeError::Signing))?;
    let public_key = subject_key.public_key.into_zeroizing();
    if Some(subject_key.algorithm) != super::resolve_suite::leaf_algorithm(selected) {
        return Err(MdocEnvelopeError::Signing);
    }
    let context = sha2::digest(leaf);
    let key =
        CryptoVerificationKey::new(suite, public_key, *context.as_bytes()).map_err(|error| {
            MdocEnvelopeError::Upstream(
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
                    error.reason(),
                    (MdocEnvelopeError::Signing).into(),
                ),
            )
        })?;
    let algorithm = match selected {
        MdocIssuerAuthenticationSuite::Es384P384 => reallyme_cose::Algorithm::P384,
        MdocIssuerAuthenticationSuite::Es512P521 => reallyme_cose::Algorithm::P521,
        _ => return Err(MdocEnvelopeError::Signing),
    };
    let provider = MessageSigner {
        algorithm,
        private: signer.private_key,
        key,
    };
    let mut protected = vec![(
        Value::Integer(ALGORITHM_HEADER.into()),
        Value::Integer(signer.algorithm.identifier().into()),
    )];
    if let Some(kid) = signer.kid.filter(|kid| !kid.is_empty()) {
        protected.push((
            Value::Integer(KEY_ID_HEADER.into()),
            Value::Bytes(kid.to_vec()),
        ));
    }
    let protected = ZeroizingCborValue::new(Value::Map(protected));
    // RFC 9360 represents one certificate as a bstr; arrays contain at least
    // two certificates. Preserve that distinction in the standards adapter.
    let chain = if signer.x5chain_der.len() == 1 {
        Value::Bytes(leaf.to_vec())
    } else {
        Value::Array(
            signer
                .x5chain_der
                .iter()
                .map(|certificate| Value::Bytes(certificate.to_vec()))
                .collect(),
        )
    };
    let unprotected = ZeroizingCborValue::new(Value::Map(vec![(
        Value::Integer(X5CHAIN_HEADER.into()),
        chain,
    )]));
    let protected =
        Zeroizing::new(encode_value_to_bytes(&protected).map_err(|source| {
            MdocEnvelopeError::from_component(source, MdocEnvelopeError::Signing)
        })?);
    let unprotected =
        Zeroizing::new(encode_value_to_bytes(&unprotected).map_err(|source| {
            MdocEnvelopeError::from_component(source, MdocEnvelopeError::Signing)
        })?);
    sign_container(
        ContainerSignRequest {
            protected_headers: &protected,
            unprotected_headers: &unprotected,
            content: SigningContent::Attached(payload),
            external_aad: &[],
            policy: suite_policy::container_policy(MdocValidationProfile::Iso18013_5_2021)?,
            allowed_suites: &[suite],
            limits,
        },
        &provider,
    )
    .map(|signed| signed.encoded().to_vec())
    .map_err(|error| {
        MdocEnvelopeError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::cose(
            error.reason(),
            (MdocEnvelopeError::Signing).into(),
        ))
    })
}
