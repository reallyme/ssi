// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::identity::eudi::v1::{
    EudiCredentialTemplate, EudiCredentialTemplateKind, EudiCredentialTemplatePresence as Presence,
    EudiMdocTemplateFieldFamily, EudiMdocTemplateNamespace,
};

use super::{field, mdoc_profile, Encoding, Location};

const RULEBOOK: &str = concat!(
    "https://github.com/eu-digital-identity-wallet/eudi-doc-attestation-rulebooks-catalog/",
    "blob/288d7b5d0cf6688a844bf596935fd2ae359fc9ba/rulebooks/mdl/mdl-rulebook.md"
);
const REGULATION: &str = "https://eur-lex.europa.eu/eli/reg_impl/2026/2266/oj/eng";
const MDL_DOCUMENT_TYPE: &str = "org.iso.18013.5.1.mDL";
const MDL_NAMESPACE: &str = "org.iso.18013.5.1";
const EU_MDL_NAMESPACE: &str = "org.iso.18013.5.1.EU";

// ISO/IEC 18013-5:2021, Table 5, as adapted by Annex I 2(3) of Regulation
// (EU) 2026/2266. The rulebook predates the mandatory EU adaptations.
const ELEMENTS: &[(&str, Encoding, Presence)] = &[
    (
        "family_name",
        Encoding::CborLatin1Text150,
        Presence::Required,
    ),
    (
        "given_name",
        Encoding::CborLatin1Text150,
        Presence::Required,
    ),
    ("birth_date", Encoding::CborFullDate, Presence::Required),
    ("issue_date", Encoding::CborFullDate, Presence::Required),
    ("expiry_date", Encoding::CborFullDate, Presence::Required),
    ("issuing_country", Encoding::CborText, Presence::Required),
    (
        "issuing_authority",
        Encoding::CborLatin1Text150,
        Presence::Required,
    ),
    (
        "document_number",
        Encoding::CborLatin1Text150,
        Presence::Required,
    ),
    ("portrait", Encoding::CborMdlPortrait, Presence::Required),
    (
        "driving_privileges",
        Encoding::CborMdlDrivingPrivileges,
        Presence::Required,
    ),
    (
        "un_distinguishing_sign",
        Encoding::CborText,
        Presence::Required,
    ),
    (
        "administrative_number",
        Encoding::CborLatin1Text150,
        Presence::Optional,
    ),
    ("sex", Encoding::CborUnsigned, Presence::Optional),
    ("height", Encoding::CborUnsigned, Presence::Optional),
    ("weight", Encoding::CborUnsigned, Presence::Optional),
    ("eye_colour", Encoding::CborText, Presence::Optional),
    ("hair_colour", Encoding::CborText, Presence::Optional),
    (
        "birth_place",
        Encoding::CborLatin1Text150,
        Presence::Required,
    ),
    (
        "resident_address",
        Encoding::CborLatin1Text150,
        Presence::Optional,
    ),
    (
        "portrait_capture_date",
        Encoding::CborTdate,
        Presence::Optional,
    ),
    ("age_in_years", Encoding::CborUnsigned, Presence::Optional),
    ("age_birth_year", Encoding::CborUnsigned, Presence::Optional),
    (
        "issuing_jurisdiction",
        Encoding::CborText,
        Presence::Optional,
    ),
    ("nationality", Encoding::CborText, Presence::Optional),
    (
        "resident_city",
        Encoding::CborLatin1Text150,
        Presence::Optional,
    ),
    (
        "resident_state",
        Encoding::CborLatin1Text150,
        Presence::Optional,
    ),
    (
        "resident_postal_code",
        Encoding::CborLatin1Text150,
        Presence::Optional,
    ),
    ("resident_country", Encoding::CborText, Presence::Optional),
    (
        "family_name_national_character",
        Encoding::CborText,
        Presence::Optional,
    ),
    (
        "given_name_national_character",
        Encoding::CborText,
        Presence::Optional,
    ),
    (
        "signature_usual_mark",
        Encoding::CborBytes,
        Presence::Optional,
    ),
];

pub(super) fn template() -> EudiCredentialTemplate {
    let mut fields = ELEMENTS
        .iter()
        .map(|&(identifier, encoding, presence)| {
            field(
                Location::MdocElementIdentifier(identifier.into()),
                encoding,
                presence,
            )
        })
        .collect::<Vec<_>>();
    for (family, encoding) in [
        (
            EudiMdocTemplateFieldFamily::AgeOverThreshold,
            Encoding::CborBoolean,
        ),
        (
            EudiMdocTemplateFieldFamily::BiometricTemplate,
            Encoding::CborBytes,
        ),
    ] {
        fields.push(field(
            Location::MdocFieldFamily(family.into()),
            encoding,
            Presence::Optional,
        ));
    }
    let mut format = mdoc_profile(MDL_DOCUMENT_TYPE, MDL_NAMESPACE, fields);
    // Annex I 2(4) adds these elements without removing the ISO privileges.
    format.additional_mdoc_namespaces = vec![EudiMdocTemplateNamespace {
        issuer_namespace: EU_MDL_NAMESPACE.into(),
        fields: vec![
            field(
                Location::MdocElementIdentifier("driving_privileges_eu".into()),
                Encoding::CborMdlEuDrivingPrivileges,
                Presence::Required,
            ),
            field(
                Location::MdocElementIdentifier("administrative_information".into()),
                Encoding::CborText,
                Presence::Optional,
            ),
        ],
    }];
    EudiCredentialTemplate {
        kind: EudiCredentialTemplateKind::MobileDrivingLicence.into(),
        rulebook_uri: RULEBOOK.into(),
        regulation_uri: REGULATION.into(),
        formats: vec![format],
    }
}
