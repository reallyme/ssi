// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::cmp::Ordering;

use openssl::x509::X509;
use reallyme_trust_x509::projections::{
    CertificateProjections, DistributionPointNameProjection, GeneralNameValue,
};
use reallyme_trust_x509::{
    X509Certificate, MAX_X509_CERTIFICATE_DER_BYTES, MAX_X509_EXTENSIONS, MAX_X509_SERIAL_BYTES,
};
use x509_parser::certificate::X509Certificate as ParsedX509Certificate;
use x509_parser::extensions::ParsedExtension;
use x509_parser::oid_registry::OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER;
use x509_parser::prelude::FromDer;

use super::inspect_extensions::{inspect_aki, unsigned_integer};
use super::{CrlIssuingDistributionPoint, ParsedOpenSslCrl};
use crate::{StatusCheckError, StatusChecker};

/// Default clock-skew allowance applied to CRL `thisUpdate`/`nextUpdate`.
pub const DEFAULT_CRL_ALLOWED_SKEW_SECS: u64 = 300;
/// Seven-day relying-party ceiling available as an explicit policy choice.
pub const DEFAULT_MAX_CRL_AGE_SECS: u64 = 7 * 86_400;

/// CRL-based status checker backed by verified OpenSSL CRLs
pub struct CrlChecker {
    crls: Vec<ParsedOpenSslCrl>,
    allowed_skew_secs: u64,
    max_age_secs: Option<u64>,
}

/// Outcome of evaluating one matching CRL.
enum CrlVerdict {
    Revoked,
    Suspended,
    NotRevoked,
    Rejected(StatusCheckError),
}

impl CrlChecker {
    /// Create a CRL status checker from already parsed and verified CRLs.
    pub fn new(mut crls: Vec<ParsedOpenSslCrl>) -> Self {
        // Preserve the wiping owner when preparing logarithmic serial lookup.
        for crl in &mut crls {
            crl.revoked_serials.sort_unstable_by(|left, right| {
                normalize_serial(left).cmp(normalize_serial(right))
            });
            crl.suspended_serials.sort_unstable_by(|left, right| {
                normalize_serial(left).cmp(normalize_serial(right))
            });
        }
        Self {
            crls,
            allowed_skew_secs: DEFAULT_CRL_ALLOWED_SKEW_SECS,
            max_age_secs: None,
        }
    }

    /// Override the clock-skew allowance applied to CRL freshness checks.
    pub fn with_allowed_skew_secs(mut self, allowed_skew_secs: u64) -> Self {
        self.allowed_skew_secs = allowed_skew_secs;
        self
    }

    /// Override the relying-party age ceiling applied even when a CRL carries
    /// a much later `nextUpdate`.
    pub fn with_max_age_secs(mut self, max_age_secs: u64) -> Self {
        self.max_age_secs = Some(max_age_secs);
        self
    }
}

// CRL serial numbers may include ASN.1 sign padding; comparison uses the
// canonical unsigned serial bytes.
fn normalize_serial(serial: &[u8]) -> &[u8] {
    let start = serial
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(serial.len());
    serial.get(start..).unwrap_or_default()
}

impl ParsedOpenSslCrl {
    fn evaluate(
        &self,
        serial: &[u8],
        now_unix: u64,
        skew: u64,
        max_age_secs: Option<u64>,
    ) -> CrlVerdict {
        // RFC 5280 Section 5.1.2.4/5.1.2.5: a CRL is only usable between
        // thisUpdate and nextUpdate. Skew widens the window in the accepting
        // direction and every addition is checked so extreme values cannot
        // wrap into a fresh window.
        if self.next_update_unix < self.this_update_unix {
            return CrlVerdict::Rejected(StatusCheckError::InvalidList);
        }
        let Some(latest_acceptable_this_update) = now_unix.checked_add(skew) else {
            return CrlVerdict::Rejected(StatusCheckError::InvalidList);
        };
        if self.this_update_unix > latest_acceptable_this_update {
            return CrlVerdict::Rejected(StatusCheckError::NotYetValid);
        }
        let Some(expires_at) = self.next_update_unix.checked_add(skew) else {
            return CrlVerdict::Rejected(StatusCheckError::InvalidList);
        };
        if now_unix > expires_at {
            return CrlVerdict::Rejected(StatusCheckError::Expired);
        }
        if let Some(max_age_secs) = max_age_secs {
            let Some(max_age_expires_at) = self
                .this_update_unix
                .checked_add(max_age_secs)
                .and_then(|value| value.checked_add(skew))
            else {
                return CrlVerdict::Rejected(StatusCheckError::InvalidList);
            };
            if now_unix >= max_age_expires_at {
                return CrlVerdict::Rejected(StatusCheckError::Expired);
            }
        }

        if has_serial(&self.revoked_serials, serial) {
            CrlVerdict::Revoked
        } else if has_serial(&self.suspended_serials, serial) {
            CrlVerdict::Suspended
        } else {
            CrlVerdict::NotRevoked
        }
    }
}

fn has_serial(serials: &[Vec<u8>], serial: &[u8]) -> bool {
    serials
        .binary_search_by(|candidate| normalize_serial(candidate).cmp(serial))
        .is_ok()
}

fn applies_to(
    scope: &CrlIssuingDistributionPoint,
    certificate: &CertificateProjections<'_>,
) -> bool {
    certificate
        .crl_distribution_points()
        .is_some_and(|extension| {
            extension.points().iter().any(|point| {
                // A direct, all-reasons result needs a direct certificate point
                // with no reason partition. Other points cannot establish coverage.
                if point.crl_issuer().is_some() || point.reasons().is_some() {
                    return false;
                }
                let Some(DistributionPointNameProjection::FullName(names)) =
                    point.distribution_point()
                else {
                    return false;
                };
                names.iter().any(|name| {
                    let GeneralNameValue::UniformResourceIdentifier(uri) = name.value() else {
                        return false;
                    };
                    scope
                        .uri
                        .iter()
                        .any(|candidate| candidate.as_ref() == uri.as_str())
                })
            })
        })
}

/// Deterministic severity used to report one error when every matching CRL is
/// unusable, independent of the order in which CRLs were supplied.
const fn rejection_rank(error: StatusCheckError) -> u8 {
    match error {
        StatusCheckError::InvalidList => 3,
        StatusCheckError::NotYetValid => 2,
        StatusCheckError::Expired => 1,
        _ => 0,
    }
}

impl StatusChecker for CrlChecker {
    fn check(&self, cert: &X509Certificate, now_unix: u64) -> Result<(), StatusCheckError> {
        // Derive issuer, key identifier, serial, and scope from the encoded
        // certificate. Strict mDL compares Name DER. The issuer-wide and named
        // policies use OpenSSL's semantic Name comparison.
        if cert.der.len() > MAX_X509_CERTIFICATE_DER_BYTES {
            return Err(StatusCheckError::InvalidList);
        }
        let (remaining, trusted_cert) = ParsedX509Certificate::from_der(&cert.der)
            .map_err(|_| StatusCheckError::InvalidList)?;
        if !remaining.is_empty() || trusted_cert.extensions().len() > MAX_X509_EXTENSIONS {
            return Err(StatusCheckError::InvalidList);
        }
        let extensions = trusted_cert
            .extensions_map()
            .map_err(|_| StatusCheckError::InvalidList)?;
        if trusted_cert.extensions().iter().any(|extension| {
            extension.critical
                && matches!(
                    extension.parsed_extension(),
                    ParsedExtension::ParseError { .. }
                )
        }) {
            return Err(StatusCheckError::InvalidList);
        }
        // Keep the identifying metadata borrowed from DER throughout checking.
        let issuer_key = extensions
            .get(&OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER)
            .ok_or(StatusCheckError::Unavailable)
            .and_then(|extension| {
                inspect_aki(extension).map_err(|_| StatusCheckError::InvalidList)
            })?
            .ok_or(StatusCheckError::Unavailable)?;
        let serial = unsigned_integer(trusted_cert.raw_serial(), MAX_X509_SERIAL_BYTES)
            .map_err(|_| StatusCheckError::InvalidList)?;
        let serial = normalize_serial(serial);
        let encoded_cert = X509::from_der(&cert.der).map_err(|_| StatusCheckError::InvalidList)?;
        let mut projections = None;

        // Every CRL from this issuer is evaluated so the outcome does not
        // depend on input order: any fresh CRL listing the serial wins, then
        // any fresh CRL that does not list it.
        let mut saw_fresh_not_revoked = false;
        let mut saw_suspended = false;
        let mut rejection: Option<StatusCheckError> = None;
        for crl in self
            .crls
            .iter()
            .filter(|candidate| candidate.issuer_key.as_slice() == issuer_key)
        {
            let Ok(issuer) = X509::from_der(&crl.issuer_der) else {
                continue;
            };
            let issuer_matches = if let Some(name) = &crl.iso_issuer_name {
                trusted_cert.issuer().as_raw() == name.as_slice()
            } else {
                encoded_cert
                    .issuer_name()
                    .try_cmp(issuer.subject_name())
                    .map_err(|_| StatusCheckError::InvalidList)?
                    == Ordering::Equal
            };
            if !issuer_matches {
                continue;
            }
            let Ok(issuer_public_key) = issuer.public_key() else {
                continue;
            };
            let Ok(true) = encoded_cert.verify(&issuer_public_key) else {
                continue;
            };
            if let Some(scope) = &crl.scope {
                let certificate = match &projections {
                    Some(certificate) => certificate,
                    None => projections.insert(
                        cert.projections()
                            .map_err(|_| StatusCheckError::InvalidList)?,
                    ),
                };
                if !applies_to(scope, certificate) {
                    continue;
                }
            }
            match crl.evaluate(serial, now_unix, self.allowed_skew_secs, self.max_age_secs) {
                CrlVerdict::Revoked => return Err(StatusCheckError::Revoked),
                CrlVerdict::Suspended => saw_suspended = true,
                CrlVerdict::NotRevoked => saw_fresh_not_revoked = true,
                CrlVerdict::Rejected(error) => {
                    let replace = rejection
                        .map(|current| rejection_rank(error) > rejection_rank(current))
                        .unwrap_or(true);
                    if replace {
                        rejection = Some(error);
                    }
                }
            }
        }

        if saw_suspended {
            return Err(StatusCheckError::Suspended);
        }

        if saw_fresh_not_revoked {
            return Ok(());
        }
        Err(rejection.unwrap_or(StatusCheckError::Unavailable))
    }
}

#[cfg(test)]
#[path = "checker_tests.rs"]
mod tests;
