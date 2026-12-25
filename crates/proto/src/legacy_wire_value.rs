// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Preserve the complete Serde unit-enum contract from schema-owned metadata.

#[derive(Debug, thiserror::Error)]
#[error("unsupported legacy value")]
enum LegacyValueErrorReason {
    Unsupported,
    #[error("legacy value collection exceeds its bound")]
    ResourceLimit,
}

pub(crate) trait LegacyWireValue: Copy + Eq + 'static {
    const TYPE_NAME: &'static str;
    const NAMES: &'static [&'static str];
    fn by_label(text: &str) -> Option<Self>;
    fn by_index(index: u32) -> Option<Self>;
    fn projection(self) -> Option<(&'static str, u32)>;
}

pub(crate) use generated_legacy_wire_labels::{
    deserialize, deserialize_bound, deserialize_many_bound, serialize, serialize_bound,
    serialize_enum, serialize_enum_many, serialize_many_bound, serialize_required,
};

#[path = "generated/buffa/legacy_wire_labels.rs"]
mod generated_legacy_wire_labels;
