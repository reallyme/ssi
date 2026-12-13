// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

fn decode_public_key_bytes(
    representation: &PublicKeyRepresentation,
) -> Result<Zeroizing<Vec<u8>>, ClaimsError> {
    match representation {
        PublicKeyRepresentation::JwkJson(value) => {
            let parsed = parse_public_jwk(value)?;
            let jwk = protected_public_jwk(&parsed)?;
            jwk.as_jwk().public_key_bytes().map(Zeroizing::new).map_err(|error| ClaimsError::Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure::crypto(error.reason(), ({
                ClaimsError::InvalidInput(ClaimsInvalidReason::InvalidCommitmentMaterial)
            }).into())))
        }
        PublicKeyRepresentation::CoseKey(value) => {
            let key = cose_key_from_slice(value).map_err(|_| {
                ClaimsError::InvalidInput(ClaimsInvalidReason::InvalidCommitmentMaterial)
            })?;
            cose_key_to_public_bytes(&key).map(Zeroizing::new).map_err(|_| {
                ClaimsError::InvalidInput(ClaimsInvalidReason::InvalidCommitmentMaterial)
            })
        }
        PublicKeyRepresentation::Multikey(value) => reallyme_codec::multikey::parse_multikey(value)
            .map(|parsed| Zeroizing::new(parsed.public_key().to_vec()))
            .map_err(|_| ClaimsError::InvalidInput(ClaimsInvalidReason::InvalidCommitmentMaterial)),
        PublicKeyRepresentation::SubjectPublicKeyInfoDer(value) => {
            parse_subject_public_key_info_der(value)
                .map(|spki| spki.public_key.into_zeroizing()).map_err(|source| ClaimsError::from_component(source, {
                    ClaimsError::InvalidInput(ClaimsInvalidReason::InvalidCommitmentMaterial)
                }))
        }
        PublicKeyRepresentation::Raw { bytes, .. } => Ok(Zeroizing::new(bytes.clone())),
    }
}

/// Validate that a representation contains supported public key material and
/// does not smuggle private or symmetric key bytes across a public boundary.
pub fn validate_public_key_representation(
    algorithm: CredentialAlgorithm,
    representation: &PublicKeyRepresentation,
) -> Result<(), ClaimsError> {
    if matches!(algorithm, CredentialAlgorithm::Unspecified)
        || !valid_public_key_representation(algorithm, representation)
    {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidCommitmentMaterial,
        ));
    }
    Ok(())
}

fn validate_signature(signature: &Signature) -> Result<(), ClaimsError> {
    if signature.raw_rs.is_empty() || validate_public_key_ref(&signature.verification_key).is_err()
    {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidCommitmentMaterial,
        ));
    }
    Ok(())
}

fn valid_key_reference(reference: &KeyReference) -> bool {
    match reference {
        KeyReference::DidVerificationMethod(value) => {
            !value.trim().is_empty() && value.len() <= MAX_PUBLIC_KEY_MATERIAL_BYTES
        }
        KeyReference::X509Certificate(value) => valid_x509_certificate(value),
        KeyReference::DirectPublicKey => true,
    }
}

fn valid_public_key_representation(
    algorithm: CredentialAlgorithm,
    representation: &PublicKeyRepresentation,
) -> bool {
    match representation {
        PublicKeyRepresentation::JwkJson(value) => valid_public_jwk(algorithm, value),
        PublicKeyRepresentation::CoseKey(value) => valid_public_cose_key(algorithm, value),
        PublicKeyRepresentation::Multikey(value) => {
            if value.is_empty() || value.len() > MAX_PUBLIC_KEY_MATERIAL_BYTES {
                return false;
            }
            let Ok(parsed) = reallyme_codec::multikey::parse_multikey(value) else {
                return false;
            };
            multikey_algorithm_matches(algorithm, parsed.algorithm_name())
                && public_key_shape_matches(algorithm, parsed.public_key())
        }
        PublicKeyRepresentation::SubjectPublicKeyInfoDer(value) => {
            valid_subject_public_key_info(algorithm, value)
        }
        PublicKeyRepresentation::Raw {
            serialization,
            bytes,
        } => {
            if bytes.is_empty() || bytes.len() > MAX_PUBLIC_KEY_MATERIAL_BYTES {
                return false;
            }
            match (algorithm, serialization) {
                (
                    CredentialAlgorithm::Ed25519 | CredentialAlgorithm::X25519,
                    RawPublicKeySerialization::FixedWidth,
                ) => bytes.len() == 32,
                (
                    CredentialAlgorithm::P256
                    | CredentialAlgorithm::Secp256k1
                    | CredentialAlgorithm::Es256kRecovery,
                    RawPublicKeySerialization::Sec1Compressed,
                ) => valid_sec1_public_key(algorithm, bytes) && bytes.len() == 33,
                (
                    CredentialAlgorithm::P256
                    | CredentialAlgorithm::Secp256k1
                    | CredentialAlgorithm::Es256kRecovery,
                    RawPublicKeySerialization::Sec1Uncompressed,
                ) => valid_sec1_public_key(algorithm, bytes) && bytes.len() == 65,
                (CredentialAlgorithm::MlDsa44, RawPublicKeySerialization::FixedWidth) => {
                    bytes.len() == 1_312
                }
                (CredentialAlgorithm::MlDsa65, RawPublicKeySerialization::FixedWidth) => {
                    bytes.len() == 1_952
                }
                (CredentialAlgorithm::MlDsa87, RawPublicKeySerialization::FixedWidth) => {
                    bytes.len() == 2_592
                }
                (CredentialAlgorithm::MlKem768, RawPublicKeySerialization::FixedWidth) => {
                    bytes.len() == 1_184
                }
                (CredentialAlgorithm::MlKem1024, RawPublicKeySerialization::FixedWidth) => {
                    bytes.len() == 1_568
                }
                (algorithm, RawPublicKeySerialization::FixedWidth) => {
                    slh_dsa_public_key_length(algorithm) == Some(bytes.len())
                }
                _ => false,
            }
        }
    }
}

fn valid_public_jwk(algorithm: CredentialAlgorithm, value: &[u8]) -> bool {
    if value.is_empty() || value.len() > MAX_PUBLIC_KEY_MATERIAL_BYTES {
        return false;
    }
    let Ok(parsed) = parse_public_jwk(value) else {
        return false;
    };
    let Ok(jwk) = protected_public_jwk(&parsed) else {
        return false;
    };
    // Generated admission rejects private and symmetric members. The shared
    // protected adapter also validates the complete public-key profile.
    let exact_algorithm_matches = match (jwk.as_jwk(), algorithm) {
        (reallyme_crypto::jwk::Jwk::Ec(value), CredentialAlgorithm::P256) => value.crv == "P-256",
        (reallyme_crypto::jwk::Jwk::Ec(value), CredentialAlgorithm::Secp256k1) => {
            value.crv == "secp256k1"
        }
        (reallyme_crypto::jwk::Jwk::Okp(value), CredentialAlgorithm::Ed25519) => {
            value.crv == "Ed25519"
        }
        (reallyme_crypto::jwk::Jwk::Okp(value), CredentialAlgorithm::X25519) => {
            value.crv == "X25519"
        }
        (reallyme_crypto::jwk::Jwk::Akp(value), CredentialAlgorithm::MlDsa44) => {
            value.alg == "ML-DSA-44"
        }
        (reallyme_crypto::jwk::Jwk::Akp(value), CredentialAlgorithm::MlDsa65) => {
            value.alg == "ML-DSA-65"
        }
        (reallyme_crypto::jwk::Jwk::Akp(value), CredentialAlgorithm::MlDsa87) => {
            value.alg == "ML-DSA-87"
        }
        (reallyme_crypto::jwk::Jwk::Akp(value), CredentialAlgorithm::MlKem768) => {
            value.alg == "ML-KEM-768"
        }
        (reallyme_crypto::jwk::Jwk::Akp(value), CredentialAlgorithm::MlKem1024) => {
            value.alg == "ML-KEM-1024"
        }
        (reallyme_crypto::jwk::Jwk::Akp(value), algorithm) => algorithm
            .crypto_signature_algorithm()
            .is_some_and(|scheme| scheme.slh_dsa_sizes().is_some() && value.alg == scheme.as_str()),
        _ => false,
    };
    exact_algorithm_matches
        && valid_jwk_key_operations(algorithm, parsed.key_ops.as_option())
        && jwk
            .as_jwk()
            .public_key_bytes()
            .map(Zeroizing::new)
            .is_ok_and(|bytes| public_key_shape_matches(algorithm, bytes.as_slice()))
}

fn valid_public_cose_key(algorithm: CredentialAlgorithm, value: &[u8]) -> bool {
    if value.is_empty() || value.len() > MAX_PUBLIC_KEY_MATERIAL_BYTES {
        return false;
    }
    let Ok(key) = cose_key_from_slice(value) else {
        return false;
    };
    let Ok(public_key) = cose_key_to_public_bytes(&key).map(Zeroizing::new) else {
        return false;
    };
    let signature_algorithm_matches = match cose_key_signature_algorithm(&key) {
        Ok(Some(value)) => cose_signature_algorithm_matches(algorithm, value),
        Ok(None) => matches!(
            algorithm,
            CredentialAlgorithm::MlKem768 | CredentialAlgorithm::MlKem1024
        ),
        Err(_) => false,
    };
    // `CoseKey` owns all byte parameters behind a zeroize-on-drop boundary.
    // A valid public key is precisely one for which public extraction succeeds
    // and private extraction reports absence rather than yielding key bytes.
    signature_algorithm_matches
        && public_key_shape_matches(algorithm, public_key.as_slice())
        && matches!(
            cose_key_to_private_bytes(&key),
            Err(CoseError::MissingKeyMaterial)
        )
}

fn cose_signature_algorithm_matches(
    algorithm: CredentialAlgorithm,
    cose_algorithm: CoseSignatureAlgorithm,
) -> bool {
    matches!(
        (algorithm, cose_algorithm),
        (
            CredentialAlgorithm::Ed25519,
            CoseSignatureAlgorithm::Ed25519
        ) | (CredentialAlgorithm::P256, CoseSignatureAlgorithm::Es256)
            | (CredentialAlgorithm::P256, CoseSignatureAlgorithm::Esp256)
            | (
                CredentialAlgorithm::Secp256k1,
                CoseSignatureAlgorithm::Es256K
            )
            | (
                CredentialAlgorithm::Es256kRecovery,
                CoseSignatureAlgorithm::Es256K
            )
            | (
                CredentialAlgorithm::MlDsa44,
                CoseSignatureAlgorithm::MlDsa44
            )
            | (
                CredentialAlgorithm::MlDsa65,
                CoseSignatureAlgorithm::MlDsa65
            )
            | (
                CredentialAlgorithm::MlDsa87,
                CoseSignatureAlgorithm::MlDsa87
            )
    )
}

fn multikey_algorithm_matches(algorithm: CredentialAlgorithm, value: &str) -> bool {
    matches!(
        (algorithm, value),
        (CredentialAlgorithm::Ed25519, "Ed25519")
            | (CredentialAlgorithm::X25519, "X25519")
            | (CredentialAlgorithm::P256, "P-256")
            | (CredentialAlgorithm::Secp256k1, "secp256k1")
            | (CredentialAlgorithm::Es256kRecovery, "secp256k1")
            | (CredentialAlgorithm::MlDsa44, "ML-DSA-44")
            | (CredentialAlgorithm::MlDsa65, "ML-DSA-65")
            | (CredentialAlgorithm::MlDsa87, "ML-DSA-87")
            | (CredentialAlgorithm::MlKem768, "ML-KEM-768")
            | (CredentialAlgorithm::MlKem1024, "ML-KEM-1024")
    )
}

fn public_key_shape_matches(algorithm: CredentialAlgorithm, value: &[u8]) -> bool {
    match algorithm {
        CredentialAlgorithm::Ed25519 | CredentialAlgorithm::X25519 => value.len() == 32,
        CredentialAlgorithm::P256
        | CredentialAlgorithm::Secp256k1
        | CredentialAlgorithm::Es256kRecovery => valid_sec1_public_key(algorithm, value),
        CredentialAlgorithm::MlDsa44 => value.len() == 1_312,
        CredentialAlgorithm::MlDsa65 => value.len() == 1_952,
        CredentialAlgorithm::MlDsa87 => value.len() == 2_592,
        CredentialAlgorithm::MlKem768 => value.len() == 1_184,
        CredentialAlgorithm::MlKem1024 => value.len() == 1_568,
        CredentialAlgorithm::SlhDsaSha2128s
        | CredentialAlgorithm::SlhDsaSha2128f
        | CredentialAlgorithm::SlhDsaSha2192s
        | CredentialAlgorithm::SlhDsaSha2192f
        | CredentialAlgorithm::SlhDsaSha2256s
        | CredentialAlgorithm::SlhDsaSha2256f =>
            slh_dsa_public_key_length(algorithm) == Some(value.len()),
        CredentialAlgorithm::Unspecified => false,
    }
}

fn slh_dsa_public_key_length(algorithm: CredentialAlgorithm) -> Option<usize> {
    algorithm.crypto_signature_algorithm()?.slh_dsa_sizes().map(|sizes| sizes.public_key)
}

fn valid_sec1_public_key(algorithm: CredentialAlgorithm, value: &[u8]) -> bool {
    #[cfg(any(feature = "native", feature = "wasm"))]
    match algorithm {
        CredentialAlgorithm::P256 => match value.len() {
            33 => reallyme_crypto::p256::decompress_public_key(value).is_ok(),
            65 => reallyme_crypto::p256::compress_public_key(value).is_ok(),
            _ => false,
        },
        CredentialAlgorithm::Secp256k1 | CredentialAlgorithm::Es256kRecovery => {
            reallyme_crypto::secp256k1::decode_public_key(value).is_ok()
        }
        _ => false,
    }
    #[cfg(not(any(feature = "native", feature = "wasm")))]
    {
        let _ = (algorithm, value);
        false
    }
}

fn valid_x509_certificate(value: &[u8]) -> bool {
    if value.is_empty() || value.len() > MAX_PUBLIC_KEY_MATERIAL_BYTES {
        return false;
    }
    validate_certificate_der(value)
}

fn valid_subject_public_key_info(algorithm: CredentialAlgorithm, value: &[u8]) -> bool {
    if value.is_empty() || value.len() > MAX_PUBLIC_KEY_MATERIAL_BYTES {
        return false;
    }
    let Ok(spki) = parse_subject_public_key_info_der(value) else {
        return false;
    };
    subject_public_key_algorithm_matches(algorithm, spki.algorithm)
        && public_key_shape_matches(algorithm, spki.public_key.as_slice())
}

fn subject_public_key_algorithm_matches(
    algorithm: CredentialAlgorithm,
    parsed: SubjectPublicKeyAlgorithm,
) -> bool {
    match algorithm {
        CredentialAlgorithm::Ed25519 => parsed == SubjectPublicKeyAlgorithm::Ed25519,
        CredentialAlgorithm::X25519 => parsed == SubjectPublicKeyAlgorithm::X25519,
        CredentialAlgorithm::P256 => parsed == SubjectPublicKeyAlgorithm::P256,
        CredentialAlgorithm::Secp256k1 | CredentialAlgorithm::Es256kRecovery => {
            parsed == SubjectPublicKeyAlgorithm::Secp256k1
        }
        CredentialAlgorithm::MlDsa44 => parsed == SubjectPublicKeyAlgorithm::MlDsa44,
        CredentialAlgorithm::MlDsa65 => parsed == SubjectPublicKeyAlgorithm::MlDsa65,
        CredentialAlgorithm::MlDsa87 => parsed == SubjectPublicKeyAlgorithm::MlDsa87,
        CredentialAlgorithm::MlKem768 => parsed == SubjectPublicKeyAlgorithm::MlKem768,
        CredentialAlgorithm::MlKem1024 => parsed == SubjectPublicKeyAlgorithm::MlKem1024,
        CredentialAlgorithm::SlhDsaSha2128s
        | CredentialAlgorithm::SlhDsaSha2128f
        | CredentialAlgorithm::SlhDsaSha2192s
        | CredentialAlgorithm::SlhDsaSha2192f
        | CredentialAlgorithm::SlhDsaSha2256s
        | CredentialAlgorithm::SlhDsaSha2256f
        | CredentialAlgorithm::Unspecified => false,
    }
}

fn valid_key_assurance(assurance: &KeyAssurance) -> bool {
    match assurance {
        KeyAssurance::None => true,
        KeyAssurance::KeyAttestation(value) | KeyAssurance::HardwareAttestation(value) => {
            !value.is_empty() && value.len() <= MAX_PUBLIC_KEY_MATERIAL_BYTES
        }
        KeyAssurance::X509Chain(values) => {
            !values.is_empty()
                && values.len() <= MAX_KEY_ASSURANCE_CERTIFICATES
                && values.iter().all(|value| valid_x509_certificate(value))
        }
    }
}

/// Validate one holder-private claim opening against commitment limits.
pub fn validate_claim_opening(
    commitment: &ClaimsCommitment,
    opening: &ClaimOpening,
) -> Result<(), ClaimsError> {
    validate_commitment_limits(commitment.limits)?;
    parse_claim_path(opening.claim_path.as_str())?;
    let max_value_len = usize::try_from(commitment.limits.max_value_len)
        .map_err(|_| ClaimsError::InvalidInput(ClaimsInvalidReason::InvalidCommitmentMaterial))?;
    let salt_len = usize::try_from(commitment.limits.salt_len)
        .map_err(|_| ClaimsError::InvalidInput(ClaimsInvalidReason::InvalidCommitmentMaterial))?;
    if opening.value.len() > max_value_len || opening.salt.len() != salt_len {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidCommitmentMaterial,
        ));
    }
    if opening.merkle_path.len() > MAX_CLAIM_OPENING_MERKLE_DEPTH {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidPrivateBundleTree,
        ));
    }
    for sibling in &opening.merkle_path {
        validate_hash(sibling.as_slice())?;
    }

    Ok(())
}

fn validate_supported_commitment(commitment: &ClaimsCommitment) -> Result<(), ClaimsError> {
    if commitment.hash_alg != CLAIM_COMMITMENT_HASH_ALG_SHA256 {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::UnsupportedCommitmentHash,
        ));
    }
    if !matches!(commitment.value_encoding.as_str(),
        CLAIM_COMMITMENT_VALUE_ENCODING | PLAIN_CLAIM_COMMITMENT_VALUE_ENCODING | TYPED_CLAIM_COMMITMENT_VALUE_ENCODING
    ) {
        return Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::UnsupportedCommitmentEncoding,
        ));
    }
    Ok(())
}

fn validate_hash(value: &[u8]) -> Result<(), ClaimsError> {
    if value.len() == CLAIM_COMMITMENT_HASH_BYTES {
        Ok(())
    } else {
        Err(ClaimsError::InvalidInput(
            ClaimsInvalidReason::InvalidCommitmentMaterial,
        ))
    }
}

/// Encode a top-level claim value after normalizing integers to the variant
/// named by the declared claim type.
///
/// `Signed` and `Unsigned` carry distinct commitment tags. Normalizing to the
/// declared type ensures that the same numeric claim commits to the same leaf
/// regardless of whether it arrived through JSON (which yields `Unsigned` for
/// every non-negative integer) or through a typed boundary. Values already in
/// the declared variant encode exactly as before.
fn canonical_typed_claim_value_bytes(
    claim_type: ClaimType,
    value: &ClaimValue,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, ClaimsError> {
    match (claim_type, value) {
        (ClaimType::Integer | ClaimType::SignedInteger, ClaimValue::Unsigned(unsigned)) => {
            let signed = i64::try_from(*unsigned).map_err(|_| {
                ClaimsError::InvalidInput(ClaimsInvalidReason::ClaimValueTypeMismatch)
            })?;
            encode_claim_value::encode(&ClaimValue::Signed(signed), limit)
        }
        (ClaimType::UnsignedInteger, ClaimValue::Signed(signed)) => {
            let unsigned = u64::try_from(*signed).map_err(|_| {
                ClaimsError::InvalidInput(ClaimsInvalidReason::ClaimValueTypeMismatch)
            })?;
            encode_claim_value::encode(&ClaimValue::Unsigned(unsigned), limit)
        }
        // `Number` admits both integer storage variants. Preserve the V1
        // commitment encoding used by 0.2.x: non-negative integers commit as
        // `Unsigned`, while negative integers remain `Signed`. Changing these
        // tags would invalidate already-issued credential openings.
        (ClaimType::Number, ClaimValue::Signed(signed)) if *signed >= 0 => {
            let unsigned = u64::try_from(*signed).map_err(|_| {
                ClaimsError::InvalidInput(ClaimsInvalidReason::ClaimValueTypeMismatch)
            })?;
            encode_claim_value::encode(&ClaimValue::Unsigned(unsigned), limit)
        }
        _ => encode_claim_value::encode(value, limit),
    }
}
