// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::canonical::Canonical;
use crate::core::DidCore;
use crate::error::{CanonicalStateViolation, DidCoreError};

use reallyme_crypto::sha2::digest_sha2_512;

pub(crate) fn compute_core_bytes_cid(bytes: &[u8]) -> String {
    let digest = digest_sha2_512(bytes);
    // CIDv1, DAG-CBOR, SHA2-512 and the digest length in bytes.
    const PREFIX: [u8; 4] = [0x01, 0x71, 0x13, 0x40];
    let payload: &[u8; 64] = digest.as_bytes();
    let mut cid = [0; PREFIX.len() + 64];
    for (slot, byte) in cid.iter_mut().zip(PREFIX.iter().chain(payload)) {
        *slot = *byte;
    }
    reallyme_codec::multibase::bytes_to_multibase_base32lower(&cid)
}

include!("generated/hashing_operations_api.rs");

fn compute_core_cid_impl(core: &DidCore) -> Result<String, DidCoreError> {
    let bytes = core.canonical_cbor()?;
    if bytes.is_empty() {
        return Err(DidCoreError::InvalidCanonicalState(
            CanonicalStateViolation::EmptyCoreCbor,
        ));
    }
    Ok(compute_core_bytes_cid(&bytes))
}

fn verify_core_cid_impl(cid: &str, core: &DidCore) -> Result<(bool, String, String), DidCoreError> {
    let bytes = core.canonical_cbor()?;
    if bytes.is_empty() {
        return Err(DidCoreError::InvalidCanonicalState(
            CanonicalStateViolation::EmptyCoreCbor,
        ));
    }
    let expected = compute_core_bytes_cid(&bytes);
    Ok((cid == expected, expected, cid.to_owned()))
}
