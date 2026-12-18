// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Strict TS5 v1.6 data-model projection.
//!
//! Version 1.6 is not wire-compatible with v1.5: service descriptions were
//! flattened, intermediary relationships became cross-registry references,
//! claim paths became JSON arrays, and inherited provider/legal-entity fields
//! changed shape. Keeping a separate raw type prevents accidental acceptance
//! of a hybrid document assembled from both versions.

use std::collections::BTreeMap;

use reallyme_ssi_proto::GuardedJsonString;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::json::StrictValue;

mod project;
mod reference_json;
mod validate;

include!("raw_v1_6_projection.rs");

fn deserialize_present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Zeroize, ZeroizeOnDrop)]
enum RawServiceReferenceIdentifier {
    Typed(Vec<RawIdentifier>),
    CertificateIdentifier(GuardedJsonString),
}

impl Zeroize for RawCredentialV1_6 {
    fn zeroize(&mut self) {
        self.format.zeroize();
        let metadata = core::mem::take(&mut self.meta);
        for (mut key, mut value) in metadata {
            key.zeroize();
            value.zeroize();
        }
        self.claims.zeroize();
    }
}

impl Drop for RawCredentialV1_6 {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for RawCredentialV1_6 {}

impl Zeroize for RawClaimV1_6 {
    fn zeroize(&mut self) {
        self.path.zeroize();
    }
}

impl Drop for RawClaimV1_6 {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for RawClaimV1_6 {}
