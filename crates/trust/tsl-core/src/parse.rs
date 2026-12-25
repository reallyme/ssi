// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_base64::base64_to_bytes;
use quick_xml::de::from_str;
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::ResolveResult;
use quick_xml::reader::NsReader;
use quick_xml::XmlVersion;
mod deserialize_text;

use std::collections::BTreeMap;
use time::format_description::well_known::Rfc3339;
use time::{Date, Duration, Month, OffsetDateTime, UtcOffset};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    AdditionalServiceInformation, AdditionalServiceInformationKind, LocalizedText, LocalizedUri,
    PkiServiceDigitalIdentity, QualificationAssertion, QualificationCriteria,
    QualificationCriterion, QualificationKeyUsage, QualificationKeyUsageBit,
    ServiceDigitalIdentity, ServiceQualification, ServiceQualifier, ServiceQualifierKind,
    TrustService, TrustServiceHistoryEntry, TrustServiceProvider, TrustServiceStatus,
    TrustServiceType, TrustedList, TslAddress, TslAddressContext, TslAddressFailure,
    TslDigitalIdentityFailure, TslError, TslMediaType, TslNonPkiIdentifier, TslObjectIdentifier,
    TslPointer, TslPointerQualifierFailure, TslPostalAddress, TslProviderFailure,
    TslQualificationFailure, TslRequiredField, TslResourceLimit, TslStructureFailure, TslTimestamp,
    TslUri, TslVersion, TslXmlFailure, TspRegistrationIdentifier, TspRegistrationIdentifierKind,
    XmlDsigKeyValue, MAX_TSL_URI_BYTES,
};

const TSL_NAMESPACE: &str = "http://uri.etsi.org/02231/v2#";
const XMLDSIG_NAMESPACE: &str = "http://www.w3.org/2000/09/xmldsig#";
const XMLDSIG11_NAMESPACE: &str = "http://www.w3.org/2009/xmldsig11#";
const TSL_ADDITIONAL_TYPES_NAMESPACE: &str = "http://uri.etsi.org/02231/v2/additionaltypes#";
const XADES_132_NAMESPACE: &str = "http://uri.etsi.org/01903/v1.3.2#";
const XADES_141_NAMESPACE: &str = "http://uri.etsi.org/01903/v1.4.1#";
const TSL_QUALIFICATIONS_NAMESPACE: &str =
    "http://uri.etsi.org/TrstSvc/SvcInfoExt/eSigDir-1999-93-EC-TrustedList/#";
include!("generated/parse_symbols_api.rs");
const MAX_XML_DEPTH: usize = 128;
const MAX_XML_ELEMENTS: usize = 200_000;
const MAX_XML_TEXT_BYTES: usize = 32 * 1024 * 1024;
const MAX_ATTRIBUTES_PER_ELEMENT: usize = 128;
const MAX_POINTERS: usize = 256;
const MAX_POINTER_IDENTITIES: usize = 64;
const MAX_POINTER_QUALIFIERS: usize = 16;
const MAX_HISTORY_PER_SERVICE: usize = 1_024;
const MAX_CERTIFICATES_PER_IDENTITY: usize = 32;
const MAX_DIGITAL_IDENTITIES: usize = 64;
const MAX_KEY_COMPONENT_BASE64_BYTES: usize = 2 * 1024 * 1024;
const MAX_QUALIFICATION_ELEMENTS: usize = 1_024;
const MAX_QUALIFICATION_CRITERIA_DEPTH: usize = 16;
const MAX_QUALIFICATION_CRITERIA: usize = 4_096;
const MAX_QUALIFIERS_PER_ELEMENT: usize = 32;
const MAX_KEY_USAGE_ASSERTIONS: usize = 9;
const MAX_OBJECT_IDENTIFIERS_PER_ASSERTION: usize = 128;
const MAX_SUPPLY_POINTS_PER_SERVICE: usize = 64;
const MAX_NAMES_PER_FIELD: usize = 64;
const MAX_TEXT_FIELD_BYTES: usize = 4_096;
const MAX_CERTIFICATE_BASE64_BYTES: usize = 2 * 1024 * 1024;
const REQUIRED_HISTORICAL_INFORMATION_PERIOD_DAYS: u64 = 65_535;
const REQUIRED_TSL_TAG: &str = "http://uri.etsi.org/19612/TSLTag";
const MAX_UPDATE_INTERVAL_MONTHS: u16 = 6;
const MAX_UPDATE_DST_SHIFT_SECONDS: i64 = 3_600;
const EU_GENERIC_TSL_TYPE: &str = "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric";
const EU_LIST_OF_TRUSTED_LISTS_TYPE: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUlistofthelists";

include!("generated/trust_list_projection.rs");

include!("parse/document.rs");
include!("parse/boundary.rs");
include!("parse/project.rs");
