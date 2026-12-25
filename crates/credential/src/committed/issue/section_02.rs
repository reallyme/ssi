// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Reserve once before writing salts, claim openings or digest inputs.
fn issuance_buffer<T>(capacity: usize) -> Result<Vec<T>, VcError> {
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(capacity)
        .map_err(|_| VcError::InvalidCredential)?;
    Ok(buffer)
}

/// Build Merkle tree, padding leaves to next power of 2 by repeating last leaf.
///
/// Returns:
/// - root
/// - depth
/// - merkle paths for each original leaf index (sibling hashes bottom-up)
fn build_merkle(mut leaves: Vec<Hash32>, node_tag: &[u8]) -> Result<MerkleBuild, VcError> {
    if leaves.is_empty() {
        return Err(VcError::InvalidCredential);
    }

    let orig_len = leaves.len();
    let target = next_pow2(orig_len)?;

    let padding = target
        .checked_sub(orig_len)
        .ok_or(VcError::InvalidCredential)?;
    leaves
        .try_reserve_exact(padding)
        .map_err(|_| VcError::InvalidCredential)?;
    while leaves.len() < target {
        let last = *leaves.last().ok_or(VcError::InvalidCredential)?;
        leaves.push(last);
    }

    let level_count = usize::try_from(target.checked_ilog2().ok_or(VcError::InvalidCredential)?)
        .map_err(|_| VcError::InvalidCredential)?
        .checked_add(1)
        .ok_or(VcError::InvalidCredential)?;
    let mut levels: Vec<Vec<Hash32>> = issuance_buffer(level_count)?;
    levels.push(leaves);

    while levels.last().map(|lvl| lvl.len()).unwrap_or(0) > 1 {
        let cur = levels.last().ok_or(VcError::InvalidCredential)?;
        let mut nxt = issuance_buffer(cur.len().div_ceil(2))?;

        // Levels are padded to a power of two, so every node has a right
        // sibling. A remainder would indicate a construction invariant breach.
        let (pairs, remainder) = cur.as_chunks::<2>();
        if !remainder.is_empty() {
            return Err(VcError::InvalidCredential);
        }
        for [l, r] in pairs {
            nxt.push(node_digest(node_tag, l, r)?);
        }

        levels.push(nxt);
    }

    let root = levels
        .last()
        .and_then(|lvl| lvl.first().copied())
        .ok_or(VcError::InvalidCredential)?;
    let depth = levels
        .len()
        .checked_sub(1)
        .ok_or(VcError::InvalidCredential)?;

    // For each original leaf index, compute sibling path
    let mut paths_by_index: Vec<Vec<Hash32>> = issuance_buffer(orig_len)?;

    for idx in 0..orig_len {
        let mut path = issuance_buffer(depth)?;
        let mut i = idx;

        for lvl in levels.iter().take(depth) {
            let sib = lvl
                .get(i ^ 1)
                .or_else(|| lvl.get(i))
                .copied()
                .ok_or(VcError::InvalidCredential)?;
            path.push(sib);
            i >>= 1;
        }

        paths_by_index.push(path);
    }

    Ok(MerkleBuild {
        root,
        depth,
        paths_by_index,
    })
}

fn next_pow2(n: usize) -> Result<usize, VcError> {
    if n <= 1 {
        Ok(1)
    } else {
        n.checked_next_power_of_two()
            .ok_or(VcError::InvalidCredential)
    }
}

// -----------------------------------------------------------------------------
// Helpers: claim encoding + hygiene
// -----------------------------------------------------------------------------

fn assert_safe_claim_name(name: &str) -> Result<(), VcError> {
    // Match TypeScript claim-name hygiene:
    // - reject '/'
    // - reject control chars
    // - reject DEL
    if name
        .chars()
        .any(|c| c == '/' || u32::from(c) < 0x20 || u32::from(c) == 0x7f)
    {
        return Err(VcError::InvalidCredential);
    }
    Ok(())
}

/// Produce RFC 8785 JSON Canonicalization Scheme bytes for one claim value.
fn jcs_utf8_bytes(value: &LegacyJsonValue) -> Result<Vec<u8>, VcError> {
    const MAX_CLAIM_DEPTH: u8 = 64;
    let limit =
        usize::try_from(MAX_COMMITMENT_VALUE_BYTES).map_err(|_| VcError::InvalidCredential)?;
    // Each node requires at least one byte of canonical JSON.
    if !value.is_well_formed(MAX_CLAIM_DEPTH, limit) {
        return Err(VcError::ClaimValueNotCanonical);
    }
    let bytes = identity_core_primitives::encode_json::encode_guarded_json_with_limit(value, limit)
        .map_err(|_| VcError::ClaimValueNotCanonical)?;
    let text =
        core::str::from_utf8(bytes.as_slice()).map_err(|_| VcError::ClaimValueNotCanonical)?;
    reallyme_codec::jcs::canonicalize_json_text(text)
        .map(String::into_bytes)
        .map_err(|_| VcError::ClaimValueNotCanonical)
}

// -----------------------------------------------------------------------------
// Salts
// -----------------------------------------------------------------------------

include!("generated/section_02_providers_api.rs");

include!("generated/section_02_models_api.rs");

impl SaltRng for OsSaltRng {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), VcError> {
        fill_secure_random(out, RngOutputKind::Generic).map_err(|_| VcError::EntropyUnavailable)
    }
}

fn generate_nonzero_salt<R: SaltRng + ?Sized>(
    rng: &mut R,
    len: usize,
) -> Result<Zeroizing<Vec<u8>>, VcError> {
    let mut salt = Zeroizing::new(issuance_buffer(len)?);
    salt.extend(core::iter::repeat_n(0_u8, len));
    for _ in 0..8 {
        rng.fill_bytes(&mut salt)?;
        if salt.iter().any(|b| *b != 0) {
            return Ok(salt);
        }
    }
    Err(VcError::EntropyUnavailable)
}

#[cfg(test)]
#[path = "section_02_tests.rs"]
mod jcs_tests;
