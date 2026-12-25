// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::CrlIssuingDistributionPoint;

include!("generated/parsed_crl_domain_api.rs");

include!("generated/parsed_crl_methods_api.rs");

impl ParsedOpenSslCrl {
    fn revoked_serials_impl(&self) -> &[Vec<u8>] {
        &self.revoked_serials
    }

    fn suspended_serials_impl(&self) -> &[Vec<u8>] {
        &self.suspended_serials
    }

    fn issuing_distribution_point_impl(&self) -> Option<&CrlIssuingDistributionPoint> {
        self.scope.as_ref()
    }

    fn crl_number_impl(&self) -> Option<&[u8]> {
        self.number.as_ref().map(|number| number.as_slice())
    }

    const fn this_update_unix_impl(&self) -> u64 {
        self.this_update_unix
    }

    const fn next_update_unix_impl(&self) -> u64 {
        self.next_update_unix
    }
}

impl core::fmt::Debug for ParsedOpenSslCrl {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ParsedOpenSslCrl([REDACTED])")
    }
}
