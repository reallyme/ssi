// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;
use std::sync::Arc;

use serde_json::Value;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::sensitive::JsonOwner;

/// One exact step in the processed SD-JWT payload.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SdJwtDisclosurePathComponent<'a> {
    /// A JSON object key, including numeric or punctuation-containing names.
    Name(&'a str),
    /// The zero-based position in the processed array, after omitted elements are removed.
    Index(usize),
}

impl fmt::Debug for SdJwtDisclosurePathComponent<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(_) => formatter.write_str("Name([REDACTED])"),
            Self::Index(_) => formatter.write_str("Index([REDACTED])"),
        }
    }
}

/// A directly digest-authenticated disclosure in the verified SD-JWT.
pub struct AuthenticatedSdJwtDisclosure<'a> {
    path: &'a [StoredPathStep],
    value: &'a Value,
}

impl<'a> AuthenticatedSdJwtDisclosure<'a> {
    /// Steps from the processed payload root to this disclosure, in traversal order.
    pub fn path(&self) -> impl ExactSizeIterator<Item = SdJwtDisclosurePathComponent<'a>> + 'a {
        self.path.iter().map(StoredPathStep::component)
    }

    /// The reconstructed JSON value, including any authenticated nested disclosures.
    ///
    /// The value uses the same representation as the processed payload, with
    /// numbers represented as signed or unsigned 64-bit integers or binary64.
    #[must_use]
    pub const fn value(&self) -> &'a Value {
        self.value
    }
}

impl fmt::Debug for AuthenticatedSdJwtDisclosure<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AuthenticatedSdJwtDisclosure([REDACTED])")
    }
}

type GuardedName = Arc<Zeroizing<String>>;

#[derive(PartialEq)]
enum StoredPathStep {
    Name(GuardedName),
    Index(usize),
}

impl StoredPathStep {
    fn component(&self) -> SdJwtDisclosurePathComponent<'_> {
        match self {
            Self::Name(name) => SdJwtDisclosurePathComponent::Name(name.as_str()),
            Self::Index(index) => SdJwtDisclosurePathComponent::Index(*index),
        }
    }
}

impl Zeroize for StoredPathStep {
    fn zeroize(&mut self) {
        match self {
            Self::Name(_) => *self = Self::Index(0), // The last shared owner wipes the key.
            Self::Index(index) => index.zeroize(),
        }
    }
}

#[derive(Default, PartialEq, Zeroize, ZeroizeOnDrop)]
pub(crate) struct AuthenticatedDisclosurePaths {
    paths: Vec<Vec<StoredPathStep>>,
}

impl AuthenticatedDisclosurePaths {
    pub(crate) fn iter<'a>(
        &'a self,
        root: &'a Value,
    ) -> impl Iterator<Item = AuthenticatedSdJwtDisclosure<'a>> + 'a {
        self.paths.iter().filter_map(move |path| {
            // The resolver records each path while inserting the corresponding
            // value into this same, immutable verified payload.
            let value = path
                .iter()
                .try_fold(root, |value, step| match step.component() {
                    SdJwtDisclosurePathComponent::Name(key) => value.get(key),
                    SdJwtDisclosurePathComponent::Index(index) => value.get(index),
                })?;
            Some(AuthenticatedSdJwtDisclosure { path, value })
        })
    }
}

pub(crate) struct ResolvedSdJwtPayload {
    pub(crate) payload: JsonOwner,
    pub(crate) disclosure_paths: AuthenticatedDisclosurePaths,
}

#[non_exhaustive]
pub(super) enum TraversedPathStep<'a> {
    Name {
        key: &'a str,
        guarded: Option<GuardedName>,
    },
    Index(usize),
}

impl<'a> From<SdJwtDisclosurePathComponent<'a>> for TraversedPathStep<'a> {
    fn from(component: SdJwtDisclosurePathComponent<'a>) -> Self {
        match component {
            SdJwtDisclosurePathComponent::Name(key) => Self::Name { key, guarded: None },
            SdJwtDisclosurePathComponent::Index(index) => Self::Index(index),
        }
    }
}

impl AuthenticatedDisclosurePaths {
    pub(super) fn record(&mut self, stack: &mut [TraversedPathStep<'_>]) {
        // Copy each ancestor key at most once, even when it prefixes many
        // disclosures. The verifier's depth and disclosure count bound the
        // index vectors, and no claim value is copied into this index.
        let path = stack
            .iter_mut()
            .map(|step| match step {
                TraversedPathStep::Name { key, guarded } => {
                    let name =
                        guarded.get_or_insert_with(|| Arc::new(Zeroizing::new((*key).into())));
                    StoredPathStep::Name(Arc::clone(name))
                }
                TraversedPathStep::Index(index) => StoredPathStep::Index(*index),
            })
            .collect();
        self.paths.push(path);
    }
}
