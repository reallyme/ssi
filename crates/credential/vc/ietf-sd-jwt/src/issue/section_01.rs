// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;
use std::collections::BTreeSet;

use codec_base64url::bytes_to_base64url;
use crypto_sha2_256::digest as sha2_256_digest;
use crypto_signer::Signer;
use envelopes_jwk::{proto_options::ProtectedJwk, Jwk};
use envelopes_jwt::jwt::{
    encode_signed_jwt_with_header_options, encode_signed_jwt_with_signer_and_header_options,
    JwtHeaderEncodeOptions,
};
use reallyme_crypto::{core::RngOutputKind, operations::random::fill_bytes as fill_secure_random};

use reallyme_ssi_proto::generated::legacy_json::{
    __buffa::oneof::legacy_json_value::Kind as ClaimKind, LegacyJsonObject, LegacyJsonValue,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::me_profile::{insert_me_profile_merkle_binding, MeProfileMerkleBinding};
use crate::registered_claims::{
    is_ietf_issuer_owned_claim, is_non_selectively_disclosable_claim, SD_JWT_STRUCTURAL_CLAIMS,
};
use crate::sensitive::{
    compact_capacity, zeroize_strings, MAX_SD_JWT_DISCLOSURES, MAX_SD_JWT_ISSUER_BYTES,
    MAX_SD_JWT_SALT_BYTES,
};
use crate::{error::IetfSdJwtVcError, payload::SdJwtDisclosure, IetfSdJwtTokenStatusListReference};

include!("generated/section_01_models_api.rs");

impl IetfSdJwtHashAlgorithm {
    fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha-256",
        }
    }

    pub(crate) fn digest_b64url(self, disclosure_b64u: &str) -> String {
        match self {
            Self::Sha256 => {
                bytes_to_base64url(sha2_256_digest(disclosure_b64u.as_bytes()).as_bytes())
            }
        }
    }
}

impl IetfSdJwtJwtType {
    fn as_str(self) -> &'static str {
        match self {
            Self::DcSdJwt => "dc+sd-jwt",
        }
    }
}

include!("generated/section_01_result_api.rs");

impl fmt::Debug for IetfSdJwtIssueInput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("IetfSdJwtIssueInput([REDACTED])")
    }
}

impl Zeroize for IetfSdJwtIssueInput {
    fn zeroize(&mut self) {
        self.issuer.zeroize();
        self.confirmation_jwk.zeroize();
        self.status_list.zeroize();
        if let Some(value) = &mut self.subject {
            value.zeroize();
        }
        self.subject = None;
        if let Some(value) = &mut self.vct {
            value.zeroize();
        }
        self.vct = None;
        self.credential_types = None;
        if let Some(binding) = &mut self.me_profile_merkle_binding {
            binding.zeroize();
        }
        self.me_profile_merkle_binding = None;
        self.public_claims.zeroize();
        self.selective_claims.zeroize();
    }
}

impl Drop for IetfSdJwtIssueInput {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for IetfSdJwtIssueInput {}

include!("generated/section_01_methods_api.rs");

impl IetfSdJwtIssueInput {
    fn new_impl(issuer: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            subject: None,
            issued_at_unix: None,
            not_before_unix: None,
            expires_at_unix: None,
            vct: None,
            credential_types: None,
            confirmation_jwk: None,
            status_list: None,
            me_profile_merkle_binding: None,
            public_claims: LegacyJsonObject::default(),
            selective_claims: LegacyJsonObject::default(),
            hash_algorithm: IetfSdJwtHashAlgorithm::Sha256,
            jwt_type: IetfSdJwtJwtType::DcSdJwt,
            salt_len: 16,
        }
    }
}

impl fmt::Debug for IetfSdJwtIssueOutput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("IetfSdJwtIssueOutput([REDACTED])")
    }
}

impl Zeroize for IetfSdJwtIssueOutput {
    fn zeroize(&mut self) {
        self.issuer_signed_jwt.zeroize();
        zeroize_strings(&mut self.disclosures);
        for disclosure in &mut self.disclosures_decoded {
            disclosure.zeroize();
        }
        self.disclosures_decoded.clear();
    }
}

impl Drop for IetfSdJwtIssueOutput {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for IetfSdJwtIssueOutput {}

impl IetfSdJwtIssueOutput {
    fn to_compact_impl(&self) -> Result<Zeroizing<String>, IetfSdJwtVcError> {
        let capacity = compact_capacity(&self.issuer_signed_jwt, &self.disclosures, None)?;
        let mut out = Zeroizing::new(String::new());
        out.try_reserve_exact(capacity)
            .map_err(|_| IetfSdJwtVcError::ProcessingLimitExceeded)?;
        out.push_str(&self.issuer_signed_jwt);
        out.push('~');
        for disclosure in &self.disclosures {
            out.push_str(disclosure);
            out.push('~');
        }
        Ok(out)
    }
}

include!("generated/section_01_operations_api.rs");

fn issue_ietf_sd_jwt_vc_impl(
    input: &IetfSdJwtIssueInput,
    issuer_jwk: &Jwk,
    issuer_private_key: &[u8],
) -> Result<IetfSdJwtIssueOutput, IetfSdJwtVcError> {
    let mut rng = OsSaltRng;
    issue_ietf_sd_jwt_vc_with_rng(input, issuer_jwk, issuer_private_key, &mut rng)
}

#[cfg(feature = "conformance-vectors")]
fn issue_ietf_sd_jwt_vc_deterministic_impl(
    input: &IetfSdJwtIssueInput,
    issuer_jwk: &Jwk,
    issuer_private_key: &[u8],
    salt_seed: u64,
) -> Result<IetfSdJwtIssueOutput, IetfSdJwtVcError> {
    let mut rng = DeterministicSaltRng::new(salt_seed);
    issue_ietf_sd_jwt_vc_with_rng(input, issuer_jwk, issuer_private_key, &mut rng)
}

fn issue_ietf_sd_jwt_vc_with_signer_impl(
    input: &IetfSdJwtIssueInput,
    issuer_jwk: &Jwk,
    signer: &dyn Signer,
) -> Result<IetfSdJwtIssueOutput, IetfSdJwtVcError> {
    let mut rng = OsSaltRng;
    issue_ietf_sd_jwt_vc_with_signer_and_rng(input, issuer_jwk, signer, &mut rng)
}

#[cfg(feature = "conformance-vectors")]
fn issue_ietf_sd_jwt_vc_with_signer_deterministic_impl(
    input: &IetfSdJwtIssueInput,
    issuer_jwk: &Jwk,
    signer: &dyn Signer,
    salt_seed: u64,
) -> Result<IetfSdJwtIssueOutput, IetfSdJwtVcError> {
    let mut rng = DeterministicSaltRng::new(salt_seed);
    issue_ietf_sd_jwt_vc_with_signer_and_rng(input, issuer_jwk, signer, &mut rng)
}

pub(crate) trait SaltRng {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), IetfSdJwtVcError>;
}

struct OsSaltRng;

impl SaltRng for OsSaltRng {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), IetfSdJwtVcError> {
        fill_secure_random(out, RngOutputKind::Generic).map_err(|error| {
            IetfSdJwtVcError::Upstream(
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::crypto(
                    error.reason(),
                    (IetfSdJwtVcError::InvalidInput).into(),
                ),
            )
        })
    }
}

#[derive(Debug, Clone)]
#[cfg(feature = "conformance-vectors")]
struct DeterministicSaltRng {
    state: u64,
}

#[cfg(feature = "conformance-vectors")]
impl DeterministicSaltRng {
    fn new(seed: u64) -> Self {
        // Avoid all-zero xorshift64* state.
        let state = if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        };
        Self { state }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

#[cfg(feature = "conformance-vectors")]
impl SaltRng for DeterministicSaltRng {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), IetfSdJwtVcError> {
        let mut offset = 0usize;
        while offset < out.len() {
            let block = self.next_u64().to_le_bytes();
            let remaining = out
                .len()
                .checked_sub(offset)
                .ok_or(IetfSdJwtVcError::InvalidInput)?;
            let take = remaining.min(block.len());
            let end = offset
                .checked_add(take)
                .ok_or(IetfSdJwtVcError::InvalidInput)?;
            let destination = out
                .get_mut(offset..end)
                .ok_or(IetfSdJwtVcError::InvalidInput)?;
            let source = block.get(..take).ok_or(IetfSdJwtVcError::InvalidInput)?;
            destination.copy_from_slice(source);
            offset = end;
        }
        Ok(())
    }
}

pub(crate) fn issue_ietf_sd_jwt_vc_with_rng<R: SaltRng>(
    input: &IetfSdJwtIssueInput,
    issuer_jwk: &Jwk,
    issuer_private_key: &[u8],
    rng: &mut R,
) -> Result<IetfSdJwtIssueOutput, IetfSdJwtVcError> {
    issue_with_claims(input, rng, |claims| {
        issue_jwt_with_typ(claims, issuer_jwk, issuer_private_key, input.jwt_type)
    })
}

pub(crate) fn issue_ietf_sd_jwt_vc_with_signer_and_rng<R: SaltRng>(
    input: &IetfSdJwtIssueInput,
    issuer_jwk: &Jwk,
    signer: &dyn Signer,
    rng: &mut R,
) -> Result<IetfSdJwtIssueOutput, IetfSdJwtVcError> {
    issue_with_claims(input, rng, |claims| {
        issue_jwt_with_typ_using_signer(claims, issuer_jwk, signer, input.jwt_type)
    })
}

// Both signer backends must see identical claim bytes for a given salt stream.
// Reserve before drawing salts so a capacity failure cannot consume entropy
// or relocate an allocation containing a partially assembled disclosure.
fn issue_with_claims<R: SaltRng>(
    input: &IetfSdJwtIssueInput,
    rng: &mut R,
    sign: impl FnOnce(&LegacyJsonValue) -> Result<String, IetfSdJwtVcError>,
) -> Result<IetfSdJwtIssueOutput, IetfSdJwtVcError> {
    let mut payload = build_common_payload(input)?;
    let mut disclosures = Zeroizing::new(Vec::<String>::new());
    let mut disclosures_decoded = Zeroizing::new(Vec::<SdJwtDisclosure>::new());
    let count = input.selective_claims.members.len();
    if count != 0 {
        let mut digests = Zeroizing::new(Vec::<String>::new());
        digests
            .try_reserve_exact(count)
            .map_err(|_| IetfSdJwtVcError::ProcessingLimitExceeded)?;
        disclosures
            .try_reserve_exact(count)
            .map_err(|_| IetfSdJwtVcError::ProcessingLimitExceeded)?;
        disclosures_decoded
            .try_reserve_exact(count)
            .map_err(|_| IetfSdJwtVcError::ProcessingLimitExceeded)?;
        for member in &input.selective_claims.members {
            let key = member.name.as_ref();
            let value = member
                .value
                .as_option()
                .ok_or(IetfSdJwtVcError::InvalidInput)?;
            let disclosure = build_disclosure(key, value, input.salt_len, rng)?;
            let disclosure_bytes = crate::disclosure_json::encode(
                &disclosure.salt_b64u,
                Some(&disclosure.key),
                value.clone(),
            )?;
            let disclosure_b64u = bytes_to_base64url(&disclosure_bytes);
            let digest = input.hash_algorithm.digest_b64url(&disclosure_b64u);

            digests.push(digest);
            disclosures.push(disclosure_b64u);
            disclosures_decoded.push(disclosure);
        }

        digests.sort();

        let mut claims = crate::project_claims::digest_claims(
            &mut digests,
            Some(input.hash_algorithm.as_str()),
        )?;
        payload.merge(core::mem::take(
            claims
                .as_object_mut()
                .ok_or(IetfSdJwtVcError::InvalidInput)?,
        ))?;
    }

    let issuer_signed_jwt = sign(&payload.into_value())?;

    checked_issue_output(IetfSdJwtIssueOutput {
        issuer_signed_jwt,
        disclosures: core::mem::take(&mut *disclosures),
        disclosures_decoded: core::mem::take(&mut *disclosures_decoded),
    })
}

fn checked_issue_output(
    output: IetfSdJwtIssueOutput,
) -> Result<IetfSdJwtIssueOutput, IetfSdJwtVcError> {
    compact_capacity(&output.issuer_signed_jwt, &output.disclosures, None)?;
    Ok(output)
}
