// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Own and zeroize decoded generated presentation messages.

use core::fmt;

use reallyme_ssi_proto::generated::proto::identity::presentation::v1 as pb;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Non-cloneable owner for a decoded generated presentation message.
///
/// The inner Buffa message owns its fields from the start of decoding.
/// This wrapper keeps generic cloning and serialization off the decode API.
pub struct SensitivePresentationProto {
    inner: pb::Presentation,
}

impl SensitivePresentationProto {
    pub(crate) fn new(inner: pb::Presentation) -> Self {
        Self { inner }
    }

    /// Borrow the generated protobuf message without transferring ownership.
    pub(crate) fn as_proto(&self) -> &pb::Presentation {
        &self.inner
    }

    /// Mutably borrow the generated protobuf message so crate-internal
    /// conversions can move owned fields out; anything left behind is still
    /// zeroized when this owner drops.
    pub(crate) fn as_proto_mut(&mut self) -> &mut pb::Presentation {
        &mut self.inner
    }

    /// Returns whether all schema-known presentation variants have been removed.
    #[must_use]
    pub fn is_cleared(&self) -> bool {
        self.inner.kind.is_none()
    }
}

impl fmt::Debug for SensitivePresentationProto {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SensitivePresentationProto(<redacted>)")
    }
}

impl PartialEq for SensitivePresentationProto {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl Zeroize for SensitivePresentationProto {
    fn zeroize(&mut self) {
        zeroize_presentation_proto(&mut self.inner);
    }
}

impl Drop for SensitivePresentationProto {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SensitivePresentationProto {}

/// Recursively clear all schema-known material in a generated presentation.
///
/// Canonical operation owners call this helper when they embed the package's
/// generated message. Keeping cleanup here ensures a schema change cannot
/// silently diverge across operation and package boundaries.
pub fn zeroize_presentation_proto(presentation: &mut pb::Presentation) {
    presentation.zeroize();
}

#[cfg(test)]
#[path = "own_presentation_proto_tests.rs"]
mod tests;
