// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::CrlIssuingDistributionPoint;

/// Direct, complete CRL verified with the configured issuer certificate.
#[derive(ZeroizeOnDrop)]
#[cfg_attr(test, derive(Clone))]
pub struct ParsedOpenSslCrl {
    pub(super) issuer_key: Zeroizing<Vec<u8>>,
    pub(super) issuer_der: Zeroizing<Vec<u8>>,
    pub(super) iso_issuer_name: Option<Zeroizing<Vec<u8>>>,
    pub(super) scope: Option<CrlIssuingDistributionPoint>,
    pub(super) number: Option<Zeroizing<Vec<u8>>>,
    pub(super) revoked_serials: Zeroizing<Vec<Vec<u8>>>,
    pub(super) suspended_serials: Zeroizing<Vec<Vec<u8>>>,
    pub(super) this_update_unix: u64,
    pub(super) next_update_unix: u64,
}

impl ParsedOpenSslCrl {
    /// Revoked serial numbers extracted from the verified CRL.
    pub fn revoked_serials(&self) -> &[Vec<u8>] {
        &self.revoked_serials
    }

    /// Suspended serial numbers extracted from `certificateHold` entries.
    pub fn suspended_serials(&self) -> &[Vec<u8>] {
        &self.suspended_serials
    }

    /// Authenticated URI scope and extension criticality, when present.
    pub fn issuing_distribution_point(&self) -> Option<&CrlIssuingDistributionPoint> {
        self.scope.as_ref()
    }

    /// Authenticated CRL number as minimal unsigned big-endian bytes.
    /// Zero is represented by one zero byte. A deployment can use this value
    /// with its issuer and scope identity when accepting revisions.
    pub fn crl_number(&self) -> Option<&[u8]> {
        self.number.as_ref().map(|number| number.as_slice())
    }

    /// CRL `thisUpdate` as Unix seconds.
    pub const fn this_update_unix(&self) -> u64 {
        self.this_update_unix
    }

    /// CRL `nextUpdate` as Unix seconds.
    pub const fn next_update_unix(&self) -> u64 {
        self.next_update_unix
    }
}

impl core::fmt::Debug for ParsedOpenSslCrl {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ParsedOpenSslCrl([REDACTED])")
    }
}
