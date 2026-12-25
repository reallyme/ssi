// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;
use std::collections::{BTreeSet, HashMap, HashSet};

use reallyme_codec::base64url::{base64url_to_bytes, bytes_to_base64url};
use reallyme_crypto::core::{HashAlgorithm, RngOutputKind};
use reallyme_crypto::csprng::{generate_bytes, OsSecureRandom};
use reallyme_crypto::dispatch::hash_digest;
use reallyme_crypto::jwk::Jwk;
use reallyme_jose::jwt::{
    encode_signed_jwt_with_header_options, encode_signed_jwt_with_signer_and_header_options,
    JwtError, JwtHeaderEncodeOptions,
};
use reallyme_jose::Signer;
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonObject;
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::disclose::{
    create_array_element_disclosure, create_object_property_disclosure, decode_disclosure,
    DisclosureKind, ARRAY_DIGEST_CLAIM_NAME, SD_CLAIM_NAME,
};
use crate::registered_claims::is_non_selectively_disclosable_claim;
use crate::sensitive::{zeroize_json_value, zeroize_strings, JsonOwner};
use crate::{digest_disclosure, serialize_sd_jwt_compact, SdJwtEnvelopeError, SdJwtHashAlgorithm};
use reallyme_ssi_proto::GuardedJsonString as GuardedDigest;

const SD_ALG_CLAIM_NAME: &str = "_sd_alg";
const DEFAULT_SALT_BYTES: usize = 16;
const DECOY_DIGEST_BYTES: usize = 32;
const DEFAULT_ISSUER_TYP: &str = "dc+sd-jwt";
const VC_ISSUER_TYP: &str = "vc+sd-jwt";
const JWT_TYP: &str = "JWT";
const DEFAULT_MAX_DEPTH: usize = 64;
const DEFAULT_MAX_NODES: usize = 16_384;
include!("generated/section_01_symbols_api.rs");

include!("generated/section_01_providers_api.rs");

include!("generated/section_01_models_api.rs");

include!("generated/section_01_methods_api.rs");

impl SecureRandomSaltSource {
    fn new_impl() -> Self {
        SecureRandomSaltSource {
            rng: OsSecureRandom,
        }
    }
}

impl SdJwtSaltSource for SecureRandomSaltSource {
    fn next_salt(&mut self) -> Result<String, SdJwtEnvelopeError> {
        let random = generate_bytes::<DEFAULT_SALT_BYTES>(&mut self.rng, RngOutputKind::Generic)?;
        Ok(bytes_to_base64url(random.as_bytes()))
    }

    fn next_decoy_digest(&mut self) -> Result<String, SdJwtEnvelopeError> {
        let random = generate_bytes::<DECOY_DIGEST_BYTES>(&mut self.rng, RngOutputKind::Generic)?;
        Ok(bytes_to_base64url(&hash_digest(
            HashAlgorithm::Sha2_256,
            random.as_bytes(),
        )?))
    }
}

impl fmt::Debug for SdJwtDisclosureStrategy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => formatter.write_str("None"),
            Self::TopLevel => formatter.write_str("TopLevel"),
            Self::AllLevels => formatter.write_str("AllLevels"),
            Self::JsonPaths(_) => formatter.write_str("JsonPaths([REDACTED])"),
        }
    }
}

impl DecoyPolicy {
    const fn none_impl() -> Self {
        DecoyPolicy {
            object_decoys: 0,
            array_decoys: 0,
        }
    }
}

impl SdJwtIssuerType {
    fn header_value(self) -> Option<String> {
        match self {
            SdJwtIssuerType::DigitalCredentialSdJwt => Some(DEFAULT_ISSUER_TYP.to_owned()),
            SdJwtIssuerType::VerifiableCredentialSdJwt => Some(VC_ISSUER_TYP.to_owned()),
            SdJwtIssuerType::Jwt => Some(JWT_TYP.to_owned()),
            SdJwtIssuerType::Omit => None,
        }
    }
}

impl Default for SdJwtIssuancePolicy {
    fn default() -> Self {
        SdJwtIssuancePolicy {
            disclosure_strategy: SdJwtDisclosureStrategy::TopLevel,
            decoys: DecoyPolicy::none(),
            issuer_type: SdJwtIssuerType::DigitalCredentialSdJwt,
        }
    }
}

include!("generated/section_01_result_api.rs");

impl Drop for SdJwtIssuanceInput<'_> {
    fn drop(&mut self) {
        zeroize_json_value(&mut self.claims);
    }
}
impl ZeroizeOnDrop for SdJwtIssuanceInput<'_> {}

impl fmt::Debug for SdJwtIssuanceInput<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SdJwtIssuanceInput([REDACTED])")
    }
}

impl fmt::Debug for DisclosureRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DisclosureRecord([REDACTED])")
    }
}

impl Zeroize for DisclosureRecord {
    fn zeroize(&mut self) {
        self.path.zeroize();
        self.encoded.zeroize();
        self.digest.zeroize();
    }
}

impl Drop for DisclosureRecord {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DisclosureRecord {}

impl fmt::Debug for IssuedSdJwt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("IssuedSdJwt([REDACTED])")
    }
}

impl Zeroize for IssuedSdJwt {
    fn zeroize(&mut self) {
        zeroize_json_value(&mut self.issuer_payload);
        self.issuer_signed_jwt.zeroize();
        zeroize_strings(&mut self.disclosures);
        for record in &mut self.records {
            record.zeroize();
        }
        self.records.clear();
        self.compact.zeroize();
    }
}

impl Drop for IssuedSdJwt {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for IssuedSdJwt {}

fn issue_sd_jwt_impl(
    input: SdJwtIssuanceInput<'_>,
    salt_source: &mut impl SdJwtSaltSource,
) -> Result<IssuedSdJwt, SdJwtEnvelopeError> {
    issue_with(
        &input.claims,
        IssuanceSettings::from(&input.policy),
        salt_source,
        |claims, header| {
            encode_signed_jwt_with_header_options(
                claims,
                input.issuer_jwk,
                input.issuer_private_key,
                header,
            )
        },
    )
}

fn issue_sd_jwt_with_signer_impl(
    claims: LegacyJsonValue,
    issuer_jwk: &Jwk,
    signer: &dyn Signer,
    policy: &SdJwtIssuancePolicy,
    salt_source: &mut impl SdJwtSaltSource,
) -> Result<IssuedSdJwt, SdJwtEnvelopeError> {
    let claims = JsonOwner::new(claims);
    issue_with(
        &claims,
        IssuanceSettings::from(policy),
        salt_source,
        |claims, header| {
            encode_signed_jwt_with_signer_and_header_options(claims, issuer_jwk, signer, header)
        },
    )
}

#[derive(Clone, Copy)]
enum IssuanceSelection<'a> {
    Legacy(&'a SdJwtDisclosureStrategy),
    Configured(&'a BTreeSet<GuardedDigest>),
}

#[derive(Clone, Copy)]
struct IssuanceSettings<'a> {
    selection: IssuanceSelection<'a>,
    decoys: DecoyPolicy,
    issuer_type: SdJwtIssuerType,
}

impl<'a> From<&'a SdJwtIssuancePolicy> for IssuanceSettings<'a> {
    fn from(policy: &'a SdJwtIssuancePolicy) -> Self {
        Self {
            selection: IssuanceSelection::Legacy(&policy.disclosure_strategy),
            decoys: policy.decoys,
            issuer_type: policy.issuer_type,
        }
    }
}

impl IssuanceSelection<'_> {
    fn check(self) -> Result<(), SdJwtEnvelopeError> {
        if let Self::Legacy(strategy) = self {
            validate_disclosure_strategy(strategy)?;
        }
        Ok(())
    }

    fn root(self) -> &'static str {
        match self {
            Self::Legacy(_) => "$",
            Self::Configured(_) => "",
        }
    }

    fn matches(self, path: &str, direct_root_member: bool) -> bool {
        match self {
            Self::Legacy(strategy) => should_disclose(path, direct_root_member, strategy),
            Self::Configured(paths) => paths.contains(path),
        }
    }

    fn complete(self, matched: &BTreeSet<GuardedDigest>) -> bool {
        match self {
            Self::Legacy(SdJwtDisclosureStrategy::JsonPaths(paths)) => {
                paths.len() == matched.len()
                    && paths.iter().all(|path| matched.contains(path.as_str()))
            }
            Self::Legacy(_) => true,
            Self::Configured(paths) => paths == matched,
        }
    }
}

// Direct protobuf callers can supply missing oneofs or repeated object keys.
// Check before copying claims, looking up any member or invoking a signer.
// SD-JWT permits deeper trees than the recursive JSON projection. Use an
// explicit stack and charge children before scheduling them so that even a
// maliciously wide message cannot expand the stack beyond the node budget.
pub(crate) fn validate_claim_graph(
    root: &LegacyJsonValue,
    malformed: SdJwtEnvelopeError,
) -> Result<(), SdJwtEnvelopeError> {
    let mut pending = vec![(root, 0usize)];
    let mut scheduled = 1usize;
    while let Some((value, depth)) = pending.pop() {
        if depth > MAX_SD_JWT_PROCESSING_DEPTH {
            return Err(SdJwtEnvelopeError::ProcessingDepthExceeded);
        }
        let mut schedule = |children: usize| {
            scheduled = scheduled
                .checked_add(children)
                .filter(|total| *total <= MAX_SD_JWT_PROCESSING_NODES)
                .ok_or(SdJwtEnvelopeError::ProcessingNodeLimitExceeded)?;
            pending
                .try_reserve(children)
                .map_err(|_| SdJwtEnvelopeError::ProcessingNodeLimitExceeded)?;
            depth
                .checked_add(1)
                .ok_or(SdJwtEnvelopeError::ProcessingDepthExceeded)
        };
        if let Some(items) = value.as_array() {
            let next = schedule(items.len())?;
            pending.extend(items.iter().map(|item| (item, next)));
        } else if let Some(object) = value.as_object() {
            let next = schedule(object.members.len())?;
            let mut names = BTreeSet::new();
            for member in &object.members {
                let Some(child) = member.value.as_option() else {
                    return Err(malformed);
                };
                if !names.insert(member.name.as_str()) {
                    return Err(malformed);
                }
                pending.push((child, next));
            }
        } else if !value.is_well_formed(0, 1) {
            return Err(malformed);
        }
    }
    Ok(())
}

fn issue_with(
    claims: &LegacyJsonValue,
    policy: IssuanceSettings<'_>,
    salt_source: &mut impl SdJwtSaltSource,
    sign: impl FnOnce(&LegacyJsonValue, &JwtHeaderEncodeOptions) -> Result<String, JwtError>,
) -> Result<IssuedSdJwt, SdJwtEnvelopeError> {
    validate_claim_graph(claims, SdJwtEnvelopeError::InvalidIssuanceInput)?;
    if !claims.is_object() {
        return Err(SdJwtEnvelopeError::InvalidIssuanceInput);
    }
    if matches!(
        policy.issuer_type,
        SdJwtIssuerType::DigitalCredentialSdJwt | SdJwtIssuerType::VerifiableCredentialSdJwt
    ) && crate::credential_types::project_types(claims).is_err()
    {
        // The verifier requires `vct` for both SD-JWT VC media types. Reject at
        // issuance so the default API cannot create a credential that its own
        // verification policy necessarily rejects.
        return Err(SdJwtEnvelopeError::InvalidIssuanceInput);
    }

    policy.selection.check()?;
    let mut records = Vec::new();
    let mut matched_paths = BTreeSet::new();
    let mut issuer_payload = JsonOwner::new(transform_value(
        claims,
        policy.selection.root(),
        true,
        policy,
        salt_source,
        &mut records,
        &mut matched_paths,
    )?);
    if !policy.selection.complete(&matched_paths) {
        return Err(SdJwtEnvelopeError::DisclosurePathNotFound);
    }
    let mut disclosures = Zeroizing::new(
        records
            .iter()
            .map(|record| record.encoded.clone())
            .collect::<Vec<String>>(),
    );
    // Reject an inadmissible disclosure set before requesting a signature from
    // a provider whose quota or audit state may change on each request.
    crate::compact::validate_disclosures(&disclosures)?;
    let mut issuer_signed_jwt = Zeroizing::new(sign(
        &issuer_payload,
        &JwtHeaderEncodeOptions::new(policy.issuer_type.header_value()),
    )?);
    let compact = serialize_sd_jwt_compact(&issuer_signed_jwt, &disclosures)?;

    Ok(IssuedSdJwt {
        issuer_payload: issuer_payload.take(),
        issuer_signed_jwt: core::mem::take(&mut issuer_signed_jwt),
        disclosures: core::mem::take(&mut disclosures),
        records,
        compact,
    })
}
