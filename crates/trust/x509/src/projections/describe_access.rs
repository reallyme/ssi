// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{EncodedValue, GeneralNameProjection};

/// One original AccessDescription, including unknown methods and non-URI locations.
#[derive(Debug)]
pub struct AccessDescriptionProjection<'a> {
    pub(super) encoded: EncodedValue<'a>,
    pub(super) method: EncodedValue<'a>,
    pub(super) location: GeneralNameProjection<'a>,
}

impl AccessDescriptionProjection<'_> {
    /// Complete original AccessDescription SEQUENCE.
    pub fn encoded(&self) -> &EncodedValue<'_> {
        &self.encoded
    }

    /// Validated accessMethod OBJECT IDENTIFIER, retaining its original DER and octets.
    ///
    /// Unknown methods are preserved without assigning them service semantics.
    pub fn access_method(&self) -> &EncodedValue<'_> {
        &self.method
    }

    /// Complete accessLocation GeneralName choice; no alternatives are filtered out.
    pub fn access_location(&self) -> &GeneralNameProjection<'_> {
        &self.location
    }
}

/// Present Authority Information Access extension with bounded, ordered descriptors.
#[derive(Debug)]
pub struct AuthorityInformationAccessProjection<'a> {
    pub(super) encoded: EncodedValue<'a>,
    pub(super) critical: bool,
    pub(super) descriptions: Vec<AccessDescriptionProjection<'a>>,
}

impl AuthorityInformationAccessProjection<'_> {
    /// Original AuthorityInfoAccessSyntax SEQUENCE inside the extension's OCTET STRING.
    pub fn encoded(&self) -> &EncodedValue<'_> {
        &self.encoded
    }

    /// Extension-level criticality, without enforcing an application profile.
    pub fn critical(&self) -> bool {
        self.critical
    }

    /// Descriptors in encoded order, including repeated methods and locations.
    pub fn access_descriptions(&self) -> &[AccessDescriptionProjection<'_>] {
        &self.descriptions
    }
}
