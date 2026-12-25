// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0
use envelopes_x509::{
    model::{KeyUsage, X509Certificate},
    parse_cert_der, MAX_X509_CHAIN_CERTIFICATES,
};
use time::OffsetDateTime;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::dto::{X509CertificateDer, X509ChainDer};
use crate::{TrustApiError, TrustApiResult};

const MAX_CERTIFICATE_DER_BYTES: usize = 1024 * 1024;

include!("generated/x509_models_api.rs");

impl core::fmt::Debug for CertificateMetadata {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("CertificateMetadata")
            .field("subject", &"<redacted>")
            .field("issuer", &"<redacted>")
            .field("not_before", &self.not_before)
            .field("not_after", &self.not_after)
            .field("key_usage", &self.key_usage)
            .field("extended_key_usage", &"<redacted>")
            .field("serial", &"<redacted>")
            .field("signature_algorithm_oid", &self.signature_algorithm_oid)
            .finish()
    }
}

include!("generated/x509_operations_api.rs");

fn extract_certificate_metadata_impl(
    cert: &X509Certificate,
) -> TrustApiResult<CertificateMetadata> {
    Ok(CertificateMetadata {
        subject: cert.subject.clone(),
        issuer: cert.issuer.clone(),
        not_before: cert.not_before,
        not_after: cert.not_after,
        key_usage: cert.key_usage.as_ref().map(key_usage_metadata),
        extended_key_usage: cert.extended_key_usage.clone().unwrap_or_default(),
        serial: cert.serial.clone(),
        signature_algorithm_oid: cert.signature_algorithm_oid.clone(),
    })
}

fn extract_certificate_metadata_der_impl(
    cert: &X509CertificateDer,
) -> TrustApiResult<CertificateMetadata> {
    if cert.der.is_empty() || cert.der.len() > MAX_CERTIFICATE_DER_BYTES {
        return Err(TrustApiError::InvalidInput);
    }
    let x509: X509Certificate =
        parse_cert_der(&cert.der).map_err(|_| TrustApiError::InvalidInput)?;

    extract_certificate_metadata(&x509)
}

/// ---------------------------------------------------------------------------
/// Helpers
/// ---------------------------------------------------------------------------
/// Convert X.509 key usage to the package-owned typed projection.
fn key_usage_metadata(ku: &KeyUsage) -> KeyUsageMetadata {
    KeyUsageMetadata {
        digital_signature: ku.digital_signature,
        content_commitment: ku.content_commitment,
        key_encipherment: ku.key_encipherment,
        data_encipherment: ku.data_encipherment,
        key_cert_sign: ku.key_cert_sign,
        crl_sign: ku.crl_sign,
        key_agreement: ku.key_agreement,
        encipher_only: ku.encipher_only,
        decipher_only: ku.decipher_only,
    }
}

fn parse_x509_chain_der_impl(chain: &X509ChainDer) -> TrustApiResult<Vec<CertificateMetadata>> {
    if chain.certs.is_empty() || chain.certs.len() > MAX_X509_CHAIN_CERTIFICATES {
        return Err(TrustApiError::InvalidInput);
    }

    let mut out = Vec::new();
    out.try_reserve_exact(chain.certs.len())
        .map_err(|_| TrustApiError::InvalidInput)?;

    for cert in &chain.certs {
        if cert.der.is_empty() || cert.der.len() > MAX_CERTIFICATE_DER_BYTES {
            return Err(TrustApiError::InvalidInput);
        }
        let x509: X509Certificate =
            parse_cert_der(&cert.der).map_err(|_| TrustApiError::InvalidInput)?;

        let meta = crate::x509::extract_certificate_metadata(&x509)?;
        out.push(meta);
    }

    Ok(out)
}
