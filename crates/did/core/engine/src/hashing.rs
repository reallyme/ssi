// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::canonical::Canonical;
use crate::core::DidCore;
use crate::error::{CanonicalStateViolation, DidCoreError};

use reallyme_crypto::sha2::digest_sha2_512;

pub(crate) fn base32_multibase(bytes: &[u8]) -> String {
    let encoded = data_encoding::BASE32_NOPAD
        .encode(bytes)
        .to_ascii_lowercase();
    ["b", &encoded].concat()
}

pub(crate) fn compute_core_bytes_cid(bytes: &[u8]) -> String {
    let digest = digest_sha2_512(bytes);
    let mut cid = [0; 68];
    cid[..4].copy_from_slice(&[0x01, 0x71, 0x13, 0x40]);
    cid[4..].copy_from_slice(digest.as_bytes());
    base32_multibase(&cid)
}

/// Compute the CID (CIDv1, dag-cbor, sha2-512) for a DID core object.
///
/// Mirrors TS `computeCidDagCbor(coreCBOR)`.
pub fn compute_core_cid(core: &DidCore) -> Result<String, DidCoreError> {
    let bytes = core.canonical_cbor()?;
    if bytes.is_empty() {
        return Err(DidCoreError::InvalidCanonicalState(
            CanonicalStateViolation::EmptyCoreCbor,
        ));
    }
    Ok(compute_core_bytes_cid(&bytes))
}

/// Verify that a CID matches the DID core object.
///
/// Returns:
/// (ok, expected_cid, actual_cid)
pub fn verify_core_cid(cid: &str, core: &DidCore) -> Result<(bool, String, String), DidCoreError> {
    let bytes = core.canonical_cbor()?;
    if bytes.is_empty() {
        return Err(DidCoreError::InvalidCanonicalState(
            CanonicalStateViolation::EmptyCoreCbor,
        ));
    }
    let expected = compute_core_bytes_cid(&bytes);
    Ok((cid == expected, expected, cid.to_owned()))
}
