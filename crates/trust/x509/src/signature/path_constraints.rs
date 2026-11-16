// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use x509_parser::certificate::X509Certificate as ParsedCertificate;
use x509_parser::extensions::ParsedExtension;

use crate::parse::extension_kind;
use crate::{
    CertificateExtensionKind, X509Error, X509ResourceLimit, X509SignatureFailure,
    MAX_X509_EXTENSIONS,
};

/// RFC 5280 Section 4.2.1.10 id-ce-nameConstraints.
const OID_NAME_CONSTRAINTS: &str = "2.5.29.30";
/// RFC 5280 Section 4.2.1.11 id-ce-policyConstraints.
const OID_POLICY_CONSTRAINTS: &str = "2.5.29.36";
/// RFC 5280 Section 4.2.1.14 id-ce-inhibitAnyPolicy.
const OID_INHIBIT_ANY_POLICY: &str = "2.5.29.54";

/// Path-constraint extensions this lane does not process.
const UNPROCESSED_PATH_CONSTRAINT_OIDS: [&str; 3] = [
    OID_NAME_CONSTRAINTS,
    OID_POLICY_CONSTRAINTS,
    OID_INHIBIT_ANY_POLICY,
];

/// Reject certificates whose path constraints the pure-Rust lane cannot apply.
///
/// RFC 5280 Section 6.1 path validation narrows the permitted name space and
/// the valid policy tree from these extensions. This lane implements neither
/// name-constraint nor policy-tree processing, so honoring a path that carries
/// them would silently widen what the issuing CA authorized. The check applies
/// whether or not the extension is marked critical: a non-critical
/// constraint still expresses a restriction the issuer intended.
pub(super) fn reject_unprocessed_path_constraints(
    certificate: &ParsedCertificate<'_>,
) -> Result<(), X509Error> {
    if certificate.extensions().len() > MAX_X509_EXTENSIONS {
        return Err(X509Error::ResourceLimitExceeded(
            X509ResourceLimit::TooManyExtensions,
        ));
    }
    certificate
        .extensions_map()
        .map_err(|_| X509Error::DuplicateExtension)?;
    for extension in certificate.extensions() {
        let oid = extension.oid.to_id_string();
        if UNPROCESSED_PATH_CONSTRAINT_OIDS.contains(&oid.as_str())
            || (extension.critical
                && (matches!(extension_kind(&oid)?, CertificateExtensionKind::Other(_))
                    || matches!(
                        extension.parsed_extension(),
                        ParsedExtension::ParseError { .. }
                    )))
        {
            return Err(unsupported_path_constraint());
        }
    }
    Ok(())
}

/// Check the authority's signed extensions at the point it is used to verify
/// a child. The caller can edit the public certificate projections.
pub(super) fn require_issuer_authority(
    certificate: &ParsedCertificate<'_>,
) -> Result<(), X509Error> {
    let constraints = certificate
        .basic_constraints()
        .map_err(|_| unsupported_path_constraint())?;
    let key_usage = certificate
        .key_usage()
        .map_err(|_| unsupported_path_constraint())?;
    if !constraints.is_some_and(|value| value.value.ca)
        || !key_usage.is_some_and(|value| value.value.key_cert_sign())
    {
        return Err(unsupported_path_constraint());
    }
    Ok(())
}

const fn unsupported_path_constraint() -> X509Error {
    X509Error::SignatureFailed(X509SignatureFailure::UnsupportedPathConstraint)
}
