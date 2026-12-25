// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Own and zeroize decoded generated presentation messages.

use core::fmt;

use reallyme_ssi_proto::generated::proto::identity::presentation::v1 as pb;
use zeroize::{Zeroize, ZeroizeOnDrop};

include!("generated/own_presentation_proto_models_api.rs");

include!("generated/own_presentation_proto_methods_api.rs");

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

    fn is_cleared_impl(&self) -> bool {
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

include!("generated/own_presentation_proto_operations_api.rs");

fn zeroize_presentation_proto_impl(presentation: &mut pb::Presentation) {
    presentation.zeroize();
}

#[cfg(test)]
#[path = "own_presentation_proto_tests.rs"]
mod tests;
