// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[cfg(feature = "mdoc-crypto")]
const SUPPORTED_MDOC_MAJOR_VERSION: &str = "1";

/// Edition-specific interpretation of extensible ISO mdoc structures.
///
/// Selecting the draft does not claim ISO/AAMVA profile compliance. Unknown
/// members remain covered by the original signature and the normal CBOR limits;
/// they never supply or override a known field's semantics.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum MdocValidationProfile {
    /// Existing 2021 field policy and version 1.0.
    #[default]
    Iso18013_5_2021,
    /// Edition-2 DIS RFU extension points and known-major minor compatibility.
    Edition2Draft,
}

#[cfg(feature = "mdoc-crypto")]
impl MdocValidationProfile {
    pub(crate) fn accepts_version(self, version: &str) -> bool {
        if self == Self::Iso18013_5_2021 {
            return version == crate::MSO_VERSION;
        }
        let Some((major, minor)) = version.split_once('.') else {
            return false;
        };
        // Match the known major exactly; signs, whitespace, additional dots,
        // empty components and overflow are not version negotiation.
        major == SUPPORTED_MDOC_MAJOR_VERSION
            && !minor.is_empty()
            && minor.bytes().all(|b| b.is_ascii_digit())
            && minor.parse::<u64>().is_ok()
    }
}
