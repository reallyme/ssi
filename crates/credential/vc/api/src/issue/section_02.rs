// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

fn prepare_issue_request(
    mut req: IssueCredentialRequest,
    now_unix: u64,
) -> Result<(CoreIssueInput, IssueClaims), VcApiError> {
    if req.valid_until < req.valid_from {
        return Err(VcApiError::InvalidValidity);
    }
    if req.issuer_country.trim().is_empty() {
        return Err(VcApiError::InvalidIssuer);
    }

    let CredentialProfile::Custom(profile) = &req.profile;
    if profile.require_qeaa && req.qeaa.is_none() {
        return Err(VcApiError::QeaaRequired);
    }
    if let Some(qeaa) = &req.qeaa {
        screen_qeaa_metadata(qeaa, now_unix).map_err(|_| VcApiError::QeaaInvalid)?;
    }
    validate_claims_against_registry(&profile.registry, &profile.required_claim_ids, &req.claims)?;

    // IssueCredentialRequest zeroizes on drop. Replace each moved field with an
    // explicitly invalid empty sentinel so every success and failure path retains
    // a live owner that can wipe anything not transferred to the core operation.
    let profile = core::mem::replace(&mut req.profile, empty_profile());
    let issuer_identifier = core::mem::replace(
        &mut req.issuer_identifier,
        reallyme_credential::committed::model::IssuerIdentifier::Did(String::new()),
    );
    let issuer_verification_key =
        core::mem::replace(&mut req.issuer_verification_key, empty_public_key_ref());
    let issuer_country = core::mem::take(&mut req.issuer_country);
    let subject = core::mem::replace(
        &mut req.subject,
        reallyme_credential::committed::model::CredentialSubject {
            credential_subject_identifier: None,
            holder_binding:
                reallyme_credential::committed::model::HolderBinding::BearerWithoutBinding,
        },
    );
    let valid_from = req.valid_from;
    let valid_until = req.valid_until;
    let status = core::mem::replace(&mut req.status, empty_credential_status());
    let claims = IssueClaims(core::mem::take(&mut req.claims));
    let qeaa = req.qeaa.take();
    let CredentialProfile::Custom(profile) = profile;
    let CustomProfile {
        claimset_id,
        kind,
        assurance,
        domain_tags,
        limits,
        registry: _,
        require_qeaa: _,
        required_claim_ids: _,
    } = profile;

    let core = CoreIssueInput {
        kind,
        profile_id: claimset_id.clone(),
        assurance,
        issuer_identifier,
        issuer_verification_key,
        issuer_country,
        valid_from,
        valid_until,
        status,
        subject,
        claimset_id,
        domain_tags,
        limits,
        qeaa_compliance: qeaa,
    };

    Ok((core, claims))
}

fn empty_profile() -> CredentialProfile {
    CredentialProfile::Custom(CustomProfile {
        claimset_id: String::new(),
        kind: reallyme_credential::committed::model::CredentialKind::Pid,
        assurance: reallyme_credential::committed::model::AssuranceLevel::Substantial,
        domain_tags: reallyme_credential::committed::model::DomainTags {
            clm: String::new(),
            leaf: String::new(),
            node: String::new(),
        },
        limits: reallyme_credential::committed::model::CommitmentLimits {
            max_value_len: 0,
            salt_len: 0,
        },
        registry: ClaimsRegistry {
            claimset_id: String::new(),
            claims: BTreeMap::new(),
        },
        require_qeaa: false,
        required_claim_ids: Vec::new(),
    })
}

fn empty_public_key_ref() -> reallyme_credential::committed::model::PublicKeyRef {
    reallyme_credential::committed::model::PublicKeyRef {
        alg: reallyme_credential::committed::model::CredentialAlgorithm::Unspecified,
        reference: reallyme_credential::committed::model::KeyReference::DirectPublicKey,
        public_key: reallyme_credential::committed::model::PublicKeyRepresentation::Raw {
            serialization:
                reallyme_credential::committed::model::RawPublicKeySerialization::FixedWidth,
            bytes: Vec::new(),
        },
        assurance: reallyme_credential::committed::model::KeyAssurance::None,
    }
}

fn empty_credential_status() -> reallyme_credential::committed::model::CredentialStatus {
    reallyme_credential::committed::model::CredentialStatus {
        status_list_url: String::new(),
        status_list_id: [0_u8; 32],
        status_list_index: 0,
        purpose: reallyme_credential::committed::model::StatusPurpose::Revocation,
    }
}

#[cfg(feature = "ietf-sd-jwt")]
fn ietf_sd_jwt_input_from_envelope(
    envelope: &reallyme_credential::committed::model::CredentialEnvelope,
    claims: &BTreeMap<String, LegacyJsonValue>,
    cfg: &IetfSdJwtIssuerConfig,
    now_unix: u64,
) -> Result<identity_vc_ietf_sd_jwt::IetfSdJwtIssueInput, VcApiError> {
    let issuer =
        encoded_issuer_identifier(&envelope.issuer_identifier).ok_or(VcApiError::EncodingFailed)?;
    let mut input = identity_vc_ietf_sd_jwt::IetfSdJwtIssueInput::new(issuer.to_owned());
    input.subject = envelope
        .subject
        .credential_subject_identifier
        .as_ref()
        .and_then(encoded_subject_identifier)
        .map(str::to_owned);
    input.issued_at_unix = Some(now_unix);
    input.not_before_unix = Some(unix_seconds_to_u64(envelope.valid_from)?);
    input.expires_at_unix = Some(unix_seconds_to_u64(envelope.valid_until)?);
    input.vct = Some(envelope.profile_id.clone());
    // SD-JWT VC holder binding is carried only by the issuer-signed `cnf`
    // claim. Omitting it would silently downgrade a key-bound credential to a
    // bearer credential, so unrepresentable bindings fail closed.
    input.confirmation_jwk = ietf_sd_jwt_confirmation_jwk(&envelope.subject.holder_binding)?;
    input.jwt_type = cfg.jwt_type;
    input.salt_len = cfg.salt_len;

    use reallyme_ssi_proto::generated::legacy_json::LegacyJsonMember;
    input.selective_claims.members = claims
        .iter()
        .map(|(key, value)| {
            LegacyJsonMember::default()
                .with_name(key.as_str())
                .with_value(value.clone())
        })
        .collect();

    if cfg.include_me_profile_merkle_binding {
        let merkle_root_b64u =
            codec_base64url::bytes_to_base64url(envelope.claims_commitment.merkle_root.as_slice());
        input.me_profile_merkle_binding = Some(
            identity_vc_ietf_sd_jwt::MeProfileMerkleBinding::new(
                merkle_root_b64u,
                envelope.claims_commitment.hash_alg.clone(),
            )
            .map_err(|_| VcApiError::EncodingFailed)?,
        );
    }

    Ok(input)
}

/// Map a semantic holder binding to the SD-JWT VC `cnf.jwk` confirmation key.
///
/// Only bearer credentials omit `cnf`. Claims-based bindings and key
/// representations or algorithms that cannot be expressed as a public JWK are
/// rejected instead of being issued as bearer credentials.
#[cfg(feature = "ietf-sd-jwt")]
fn ietf_sd_jwt_confirmation_jwk(
    binding: &reallyme_credential::committed::model::HolderBinding,
) -> Result<Option<envelopes_jwk::proto_options::ProtectedJwk>, VcApiError> {
    use reallyme_credential::committed::model::{
        CredentialAlgorithm, HolderBinding, PublicKeyRepresentation, RawPublicKeySerialization,
    };

    const ED25519_PUBLIC_KEY_BYTES: usize = 32;

    let key = match binding {
        HolderBinding::BearerWithoutBinding => return Ok(None),
        HolderBinding::ClaimsBased(_) => return Err(VcApiError::InvalidSubject),
        HolderBinding::CryptographicKey(key) => key,
        _ => return Err(VcApiError::InvalidSubject),
    };
    let jwk = match (&key.public_key, key.alg) {
        (PublicKeyRepresentation::JwkJson(bytes), CredentialAlgorithm::Ed25519)
        | (PublicKeyRepresentation::JwkJson(bytes), CredentialAlgorithm::P256) => {
            if bytes.is_empty() || bytes.len() > reallyme_credential::MAX_PUBLIC_KEY_BYTES {
                return Err(VcApiError::InvalidSubject);
            }
            let parsed = envelopes_jwk::Jwk::from_json_bytes(bytes)
                .map_err(|_| VcApiError::InvalidSubject)?;
            return canonical_public_jwk(parsed, key.alg).map(Some);
        }
        (
            PublicKeyRepresentation::Raw {
                serialization: RawPublicKeySerialization::FixedWidth,
                bytes,
            },
            CredentialAlgorithm::Ed25519,
        ) if bytes.len() == ED25519_PUBLIC_KEY_BYTES => {
            envelopes_jwk::Jwk::Okp(envelopes_jwk::OkpJwk {
                kty: "OKP".to_owned(),
                crv: "Ed25519".to_owned(),
                x: codec_base64url::bytes_to_base64url(bytes),
                alg: None,
                use_: None,
                kid: None,
            })
        }
        (
            PublicKeyRepresentation::Raw {
                serialization:
                    RawPublicKeySerialization::Sec1Compressed
                    | RawPublicKeySerialization::Sec1Uncompressed,
                bytes,
            },
            CredentialAlgorithm::P256,
        ) => envelopes_jwk::Jwk::Ec(
            envelopes_jwk::p256_public_key_to_jwk(
                bytes,
                envelopes_jwk::JwkOptions {
                    alg: false,
                    use_sig: false,
                    use_enc: false,
                    kid: None,
                },
            )
            .map_err(|error| {
                VcApiError::Upstream(
                    reallyme_ssi_proto::upstream_failure::UpstreamFailure::crypto(
                        error.reason(),
                        (VcApiError::InvalidSubject).into(),
                    ),
                )
            })?,
        ),
        _ => return Err(VcApiError::InvalidSubject),
    };
    envelopes_jwk::proto_options::ProtectedJwk::try_from(jwk)
        .map(Some)
        .map_err(|error| {
            VcApiError::Upstream(
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::crypto(
                    error.reason(),
                    (VcApiError::InvalidSubject).into(),
                ),
            )
        })
}

/// Rebuild a caller JWK as a minimal public key matching the declared algorithm.
#[cfg(feature = "ietf-sd-jwt")]
fn canonical_public_jwk(
    mut jwk: envelopes_jwk::Jwk,
    alg: reallyme_credential::committed::model::CredentialAlgorithm,
) -> Result<envelopes_jwk::proto_options::ProtectedJwk, VcApiError> {
    use reallyme_credential::committed::model::CredentialAlgorithm;

    // The established canonical projection omits metadata before validating
    // key bytes. Retire that metadata through wiping owners, then immediately
    // transfer the complete native key to the shared protected adapter.
    match &mut jwk {
        envelopes_jwk::Jwk::Okp(value) => {
            drop(zeroize::Zeroizing::new(value.alg.take()));
            drop(zeroize::Zeroizing::new(value.use_.take()));
            drop(zeroize::Zeroizing::new(value.kid.take()));
        }
        envelopes_jwk::Jwk::Ec(value) => {
            drop(zeroize::Zeroizing::new(value.alg.take()));
            drop(zeroize::Zeroizing::new(value.use_.take()));
            drop(zeroize::Zeroizing::new(value.kid.take()));
        }
        envelopes_jwk::Jwk::Akp(_) => {}
    }
    let owner = envelopes_jwk::proto_options::ProtectedJwk::try_from(jwk).map_err(|error| {
        VcApiError::Upstream(
            reallyme_ssi_proto::upstream_failure::UpstreamFailure::crypto(
                error.reason(),
                (VcApiError::InvalidSubject).into(),
            ),
        )
    })?;
    match (owner.as_jwk(), alg) {
        (envelopes_jwk::Jwk::Okp(value), CredentialAlgorithm::Ed25519)
            if value.kty == "OKP" && value.crv == "Ed25519" =>
        {
            Ok(owner)
        }
        (envelopes_jwk::Jwk::Ec(value), CredentialAlgorithm::P256)
            if value.kty == "EC" && value.crv == "P-256" =>
        {
            Ok(owner)
        }
        _ => Err(VcApiError::InvalidSubject),
    }
}

#[cfg(any(feature = "jwt", feature = "ietf-sd-jwt"))]
fn encoded_issuer_identifier(
    reference: &reallyme_credential::committed::model::IssuerIdentifier,
) -> Option<&str> {
    match reference {
        reallyme_credential::committed::model::IssuerIdentifier::Did(value)
        | reallyme_credential::committed::model::IssuerIdentifier::FederationEntityId(value)
        | reallyme_credential::committed::model::IssuerIdentifier::OpaqueIdentifier(value)
        | reallyme_credential::committed::model::IssuerIdentifier::Uri(value) => {
            Some(value.as_str())
        }
        reallyme_credential::committed::model::IssuerIdentifier::X509Subject(_)
        | reallyme_credential::committed::model::IssuerIdentifier::PublicKey(_) => None,
        _ => None,
    }
}

#[cfg(any(feature = "jwt", feature = "ietf-sd-jwt"))]
fn encoded_subject_identifier(
    reference: &reallyme_credential::committed::model::CredentialSubjectIdentifier,
) -> Option<&str> {
    match reference {
        reallyme_credential::committed::model::CredentialSubjectIdentifier::Did(value)
        | reallyme_credential::committed::model::CredentialSubjectIdentifier::FederationEntityId(
            value,
        )
        | reallyme_credential::committed::model::CredentialSubjectIdentifier::OpaqueIdentifier(
            value,
        )
        | reallyme_credential::committed::model::CredentialSubjectIdentifier::Uri(value) => {
            Some(value.as_str())
        }
        reallyme_credential::committed::model::CredentialSubjectIdentifier::X509Subject(_)
        | reallyme_credential::committed::model::CredentialSubjectIdentifier::PublicKey(_) => None,
        _ => None,
    }
}

#[cfg(feature = "ietf-sd-jwt")]
fn unix_seconds_to_u64(value: i64) -> Result<u64, VcApiError> {
    u64::try_from(value).map_err(|_| VcApiError::InvalidValidity)
}

// This is an ownership boundary, not a second wire contract. Claims must keep
// their wiping owner when moved out of the public request before issuance.
struct IssueClaims(BTreeMap<String, LegacyJsonValue>);

impl core::ops::Deref for IssueClaims {
    type Target = BTreeMap<String, LegacyJsonValue>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl Drop for IssueClaims {
    fn drop(&mut self) {
        crate::model::zeroize_claims(&mut self.0);
    }
}
impl zeroize::ZeroizeOnDrop for IssueClaims {}
