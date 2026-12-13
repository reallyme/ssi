// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::identity::trust::x509::v1::{
    CertificateExportRequest, CertificateExportResult,
};

use crate::{parse_cert_der, X509Error};

/// Export the exact DER bytes of one signed X.509 certificate.
///
/// Structural validation and the X.509 resource limits apply before any
/// output is returned. This operation preserves all signed fields and leaves
/// signature and trust evaluation to the caller.
pub fn export_certificate(
    request: &CertificateExportRequest,
) -> Result<CertificateExportResult, X509Error> {
    let mut certificate = parse_cert_der(request.certificate_der.as_ref())?;
    Ok(CertificateExportResult::default()
        .with_certificate_der(core::mem::take(&mut certificate.der)))
}
