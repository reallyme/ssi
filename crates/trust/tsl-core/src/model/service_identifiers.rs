// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{TrustServiceStatus, TrustServiceType, TslUri};

// Use the signed ETSI values for both parsing and projection so that receipts
// preserve the exact identifier associated with each recognized state.
static SERVICE_TYPES: &[(&str, TrustServiceType)] = &[
    (
        "http://uri.etsi.org/TrstSvc/Svctype/CA/QC",
        TrustServiceType::CaQualifiedCertificates,
    ),
    (
        "http://uri.etsi.org/TrstSvc/Svctype/Certstatus/OCSP/QC",
        TrustServiceType::OcspQualifiedCertificates,
    ),
    (
        "http://uri.etsi.org/TrstSvc/Svctype/TSA/QTST",
        TrustServiceType::QualifiedTimestamp,
    ),
    (
        "http://uri.etsi.org/TrstSvc/Svctype/EAA/Q",
        TrustServiceType::QualifiedElectronicAttestation,
    ),
];

static SERVICE_STATUSES: &[(&str, TrustServiceStatus)] = &[
    (
        "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted",
        TrustServiceStatus::Granted,
    ),
    (
        "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/expired",
        TrustServiceStatus::Expired,
    ),
    (
        "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/withdrawn",
        TrustServiceStatus::Withdrawn,
    ),
    (
        "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/deprecatedatnationallevel",
        TrustServiceStatus::DeprecatedAtNationalLevel,
    ),
    (
        "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/recognisedatnationallevel",
        TrustServiceStatus::RecognisedAtNationalLevel,
    ),
    (
        "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/undersupervision",
        TrustServiceStatus::UnderSupervision,
    ),
    (
        "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/supervisionceased",
        TrustServiceStatus::SupervisionCeased,
    ),
    (
        "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/supervisionrevoked",
        TrustServiceStatus::SupervisionRevoked,
    ),
    (
        "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/accredited",
        TrustServiceStatus::Accredited,
    ),
    (
        "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/accreditationceased",
        TrustServiceStatus::AccreditationCeased,
    ),
    (
        "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/accreditationrevoked",
        TrustServiceStatus::AccreditationRevoked,
    ),
];

impl TrustServiceType {
    pub(crate) fn from_uri(uri: TslUri) -> Self {
        SERVICE_TYPES
            .iter()
            .find(|(value, _)| *value == uri.as_str())
            .map(|(_, kind)| kind.clone())
            .unwrap_or_else(|| Self::Other(uri))
    }

    /// Returns the service type identifier URI retained from the list.
    pub fn as_uri(&self) -> Option<&str> {
        match self {
            Self::Other(uri) => Some(uri.as_str()),
            known => SERVICE_TYPES
                .iter()
                .find_map(|(uri, value)| (value == known).then_some(*uri)),
        }
    }
}

impl TrustServiceStatus {
    pub(crate) fn from_uri(uri: TslUri) -> Self {
        SERVICE_STATUSES
            .iter()
            .find(|(value, _)| *value == uri.as_str())
            .map(|(_, status)| status.clone())
            .unwrap_or_else(|| Self::Other(uri))
    }

    /// Returns the status URI when the list supplied a determinate state.
    pub fn as_uri(&self) -> Option<&str> {
        match self {
            Self::Other(uri) => Some(uri.as_str()),
            known => SERVICE_STATUSES
                .iter()
                .find_map(|(uri, value)| (value == known).then_some(*uri)),
        }
    }
}
