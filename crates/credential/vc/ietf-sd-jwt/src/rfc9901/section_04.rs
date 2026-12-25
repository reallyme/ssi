// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_json::{
    __buffa::oneof::legacy_json_value::Kind as JsonKind, LegacyJsonArray, LegacyJsonMember,
    LegacyJsonObject, LegacyJsonValue,
};

const DECOY_ENTROPY_BYTES: usize = 32;
const MAX_POSITION_SAMPLING_ATTEMPTS: usize = 64;

struct TransformCtx<'a> {
    strategy: SelectiveDisclosureStrategy,
    json_paths: BTreeSet<&'a str>,
    salt_rng: &'a mut dyn Rfc9901SaltRng,
    object_decoys: u8,
    array_decoys: u8,
    disclosures: Vec<DisclosureRecord>,
    matched_paths: BTreeSet<String>,
}

trait Rfc9901SaltRng {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), IetfSdJwtVcError>;

    fn random_bytes(&mut self, len: usize) -> Result<Zeroizing<Vec<u8>>, IetfSdJwtVcError> {
        let mut out = Zeroizing::new(Vec::new());
        let count = len;
        out.try_reserve_exact(count)
            .map_err(|_| IetfSdJwtVcError::ProcessingLimitExceeded)?;
        out.resize(count, 0u8);
        self.fill_bytes(&mut out)?;
        Ok(out)
    }
}

struct Rfc9901OsSaltRng;

impl Rfc9901SaltRng for Rfc9901OsSaltRng {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), IetfSdJwtVcError> {
        fill_secure_random(out, RngOutputKind::Generic).map_err(|_| IetfSdJwtVcError::InvalidInput)
    }
}

#[cfg(feature = "conformance-vectors")]
#[derive(Debug, Clone)]
struct Rfc9901DeterministicSaltRng {
    state: u64,
}

#[cfg(feature = "conformance-vectors")]
impl Rfc9901DeterministicSaltRng {
    fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0xA5A5_1234_9E37_79B9
            } else {
                seed
            },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn fill(&mut self, out: &mut [u8]) -> Result<(), IetfSdJwtVcError> {
        let mut idx = 0usize;
        while idx < out.len() {
            let block = self.next_u64().to_le_bytes();
            let remaining = out
                .len()
                .checked_sub(idx)
                .ok_or(IetfSdJwtVcError::InvalidInput)?;
            let take = remaining.min(block.len());
            let end = idx
                .checked_add(take)
                .ok_or(IetfSdJwtVcError::InvalidInput)?;
            let destination = out
                .get_mut(idx..end)
                .ok_or(IetfSdJwtVcError::InvalidInput)?;
            let source = block.get(..take).ok_or(IetfSdJwtVcError::InvalidInput)?;
            destination.copy_from_slice(source);
            idx = end;
        }
        Ok(())
    }
}

#[cfg(feature = "conformance-vectors")]
impl Rfc9901SaltRng for Rfc9901DeterministicSaltRng {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), IetfSdJwtVcError> {
        self.fill(out)
    }
}

fn transform_value(
    value: &LegacyJsonValue,
    path: &str,
    ctx: &mut TransformCtx,
    is_root: bool,
) -> Result<LegacyJsonValue, IetfSdJwtVcError> {
    match (value.as_object(), value.as_array()) {
        (Some(map), _) => transform_object(map, path, ctx, is_root),
        (_, Some(arr)) => transform_array(arr, path, ctx),
        _ => Ok(value.clone()),
    }
}

fn transform_object(
    map: &LegacyJsonObject,
    path: &str,
    ctx: &mut TransformCtx,
    is_root: bool,
) -> Result<LegacyJsonValue, IetfSdJwtVcError> {
    let mut out = LegacyJsonObject::default();
    let mut sd_digests = Zeroizing::new(Vec::<String>::new());

    for (k, v) in map.entries() {
        if SD_JWT_STRUCTURAL_CLAIMS.contains(&k.as_str()) {
            return Err(IetfSdJwtVcError::ReservedClaimKey);
        }
        if is_root && is_non_selectively_disclosable_claim(k) {
            // Registered SD-JWT VC claims stay verbatim in the issuer payload;
            // neither the claim nor any nested member becomes disclosable.
            out.members.push(
                LegacyJsonMember::default()
                    .with_name(k.clone())
                    .with_value(v.clone()),
            );
            continue;
        }

        let child_path = object_path(path, k)?;

        let transformed_child = transform_value(v, &child_path, ctx, false)?;

        if should_disclose(&child_path, is_root, ctx.strategy, &ctx.json_paths) {
            if !ctx.matched_paths.contains(child_path.as_str()) {
                ctx.matched_paths.insert(child_path.to_string());
            }
            let mut encoded = Zeroizing::new(encode_object_disclosure(
                ctx.salt_rng,
                k,
                &transformed_child,
            )?);
            let mut digest = Zeroizing::new(bytes_to_base64url(
                sha2_256_digest(encoded.as_bytes()).as_bytes(),
            ));
            sd_digests.push(digest.to_string());
            ctx.disclosures.push(DisclosureRecord {
                path: child_path.to_string(),
                encoded: core::mem::take(&mut *encoded),
                digest: core::mem::take(&mut *digest),
            });
        } else {
            out.members.push(
                LegacyJsonMember::default()
                    .with_name(k.clone())
                    .with_value(transformed_child),
            );
        }
    }

    for _ in 0..ctx.object_decoys {
        let rnd = ctx.salt_rng.random_bytes(DECOY_ENTROPY_BYTES)?;
        let decoy = bytes_to_base64url(sha2_256_digest(&rnd).as_bytes());
        sd_digests.push(decoy);
    }

    if !sd_digests.is_empty() {
        sd_digests.sort();
        let mut claims =
            crate::project_claims::digest_claims(&mut sd_digests, is_root.then_some("sha-256"))?;
        let mut generated = claims.take();
        let Some(JsonKind::ObjectValue(object)) = generated.kind.as_mut() else {
            return Err(IetfSdJwtVcError::InvalidInput);
        };
        for member in &mut object.members {
            out.members.push(core::mem::take(member));
        }
    }
    Ok(LegacyJsonValue::default().with_kind(JsonKind::ObjectValue(Box::new(out))))
}

fn transform_array(
    arr: &[LegacyJsonValue],
    path: &str,
    ctx: &mut TransformCtx,
) -> Result<LegacyJsonValue, IetfSdJwtVcError> {
    arr.len()
        .checked_add(usize::from(ctx.array_decoys))
        .ok_or(IetfSdJwtVcError::InvalidInput)?;
    let mut out = LegacyJsonArray::default();

    for (idx, v) in arr.iter().enumerate() {
        let child_path = array_path(path, idx)?;
        let transformed = transform_value(v, &child_path, ctx, false)?;

        if should_disclose(&child_path, false, ctx.strategy, &ctx.json_paths) {
            if !ctx.matched_paths.contains(child_path.as_str()) {
                ctx.matched_paths.insert(child_path.to_string());
            }
            let mut encoded = Zeroizing::new(encode_array_disclosure(ctx.salt_rng, &transformed)?);
            let mut digest = Zeroizing::new(bytes_to_base64url(
                sha2_256_digest(encoded.as_bytes()).as_bytes(),
            ));
            out.values.push(array_digest(digest.to_string())?);
            ctx.disclosures.push(DisclosureRecord {
                path: child_path.to_string(),
                encoded: core::mem::take(&mut *encoded),
                digest: core::mem::take(&mut *digest),
            });
        } else {
            out.values.push(transformed);
        }
    }

    for _ in 0..ctx.array_decoys {
        let rnd = ctx.salt_rng.random_bytes(DECOY_ENTROPY_BYTES)?;
        let decoy = bytes_to_base64url(sha2_256_digest(&rnd).as_bytes());
        // RFC 9901 §4.2.5: decoys appended at a fixed position would be
        // trivially distinguishable from real element placeholders.
        let position = random_insert_position(ctx.salt_rng, out.values.len())?;
        // Shift generated owners in place; unlike a plain Vec, List also
        // wipes its outgrown storage when the final carried item is appended.
        let mut carry = array_digest(decoy)?;
        for slot in out.values.iter_mut().skip(position) {
            core::mem::swap(slot, &mut carry);
        }
        out.values.push(carry);
    }

    Ok(LegacyJsonValue::default().with_kind(JsonKind::ArrayValue(Box::new(out))))
}

fn array_digest(digest: String) -> Result<LegacyJsonValue, IetfSdJwtVcError> {
    let placeholder = reallyme_ssi_proto::generated::legacy_credential::SdJwtArrayDigest {
        digest: digest.into(),
    };
    let encoded = identity_core_primitives::encode_json::encode_guarded_json_with_limit(
        &placeholder,
        MAX_SD_JWT_DISCLOSURE_BYTES,
    )
    .map_err(|_| IetfSdJwtVcError::InvalidInput)?;
    buffa::DecodeOptions::new()
        .with_max_message_size(MAX_SD_JWT_DISCLOSURE_BYTES)
        .decode_json_from_slice(encoded.as_slice())
        .map_err(|_| IetfSdJwtVcError::InvalidInput)
}

/// Draw a uniformly distributed insertion index in `0..=len`.
fn random_insert_position(
    rng: &mut dyn Rfc9901SaltRng,
    len: usize,
) -> Result<usize, IetfSdJwtVcError> {
    let bound = len
        .checked_add(1)
        .and_then(|value| u64::try_from(value).ok())
        .ok_or(IetfSdJwtVcError::InvalidInput)?;
    // Rejection sampling removes modulo bias; the acceptance zone is at least
    // half of the u64 range, so the expected number of draws is below two.
    let remainder = u64::MAX
        .checked_rem(bound)
        .ok_or(IetfSdJwtVcError::InvalidInput)?;
    let zone = u64::MAX
        .checked_sub(remainder)
        .ok_or(IetfSdJwtVcError::InvalidInput)?;
    for _ in 0..MAX_POSITION_SAMPLING_ATTEMPTS {
        let mut sample = [0_u8; 8];
        rng.fill_bytes(&mut sample)?;
        let value = u64::from_le_bytes(sample);
        sample.zeroize();
        if value < zone {
            let position = value
                .checked_rem(bound)
                .ok_or(IetfSdJwtVcError::InvalidInput)?;
            return usize::try_from(position).map_err(|_| IetfSdJwtVcError::InvalidInput);
        }
    }
    Err(IetfSdJwtVcError::InvalidInput)
}

fn should_disclose(
    path: &str,
    is_direct_root_member: bool,
    strategy: SelectiveDisclosureStrategy,
    json_paths: &BTreeSet<&str>,
) -> bool {
    match strategy {
        SelectiveDisclosureStrategy::TopLevel => is_direct_root_member,
        SelectiveDisclosureStrategy::AllLevels => true,
        SelectiveDisclosureStrategy::JsonPaths => json_paths.contains(path),
    }
}

fn encode_object_disclosure(
    rng: &mut dyn Rfc9901SaltRng,
    key: &str,
    value: &LegacyJsonValue,
) -> Result<String, IetfSdJwtVcError> {
    let salt = Zeroizing::new(bytes_to_base64url(&rng.random_bytes(16)?));
    let bytes = crate::disclosure_json::encode(&salt, Some(key), value.clone())?;
    Ok(bytes_to_base64url(&bytes))
}

fn encode_array_disclosure(
    rng: &mut dyn Rfc9901SaltRng,
    value: &LegacyJsonValue,
) -> Result<String, IetfSdJwtVcError> {
    let salt = Zeroizing::new(bytes_to_base64url(&rng.random_bytes(16)?));
    let bytes = crate::disclosure_json::encode(&salt, None, value.clone())?;
    Ok(bytes_to_base64url(&bytes))
}

fn object_path(parent: &str, member: &str) -> Result<Zeroizing<String>, IetfSdJwtVcError> {
    join_path(&[parent, ".", member])
}

fn array_path(parent: &str, index: usize) -> Result<Zeroizing<String>, IetfSdJwtVcError> {
    join_path(&[parent, "[", &index.to_string(), "]"])
}

fn join_path(parts: &[&str]) -> Result<Zeroizing<String>, IetfSdJwtVcError> {
    let capacity = parts
        .iter()
        .try_fold(0usize, |length, part| length.checked_add(part.len()))
        .ok_or(IetfSdJwtVcError::InvalidInput)?;
    let mut path = Zeroizing::new(String::new());
    path.try_reserve_exact(capacity)
        .map_err(|_| IetfSdJwtVcError::InvalidInput)?;
    for part in parts {
        path.push_str(part);
    }
    Ok(path)
}

impl Drop for TransformCtx<'_> {
    fn drop(&mut self) {
        for mut path in core::mem::take(&mut self.matched_paths) {
            path.zeroize();
        }
    }
}
