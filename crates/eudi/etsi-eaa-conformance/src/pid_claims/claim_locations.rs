// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::identity::eudi::pid::v1::PidAttributeId;

pub(crate) struct ClaimLocation {
    pub(crate) id: PidAttributeId,
    pub(crate) mdoc: Option<&'static str>,
    pub(crate) sd_jwt: &'static str,
    pub(crate) kind: Kind,
}

#[derive(Clone, Copy)]
#[non_exhaustive]
pub(crate) enum Kind {
    Text,
    Address,
    Country,
    BirthDate,
    AdministrativeDate,
    BirthPlace,
    Nationalities,
    Portrait,
    Sex,
}

const fn field(
    id: PidAttributeId,
    mdoc: &'static str,
    sd_jwt: &'static str,
    kind: Kind,
) -> ClaimLocation {
    ClaimLocation {
        id,
        mdoc: Some(mdoc),
        sd_jwt,
        kind,
    }
}

// The EUDI natural-person PID rulebook's format tables define this projection.
// The SD-JWT paths are JSON pointers into the authenticated resolved payload.
pub(crate) const CLAIMS: &[ClaimLocation] = &[
    field(
        PidAttributeId::FamilyName,
        "family_name",
        "/family_name",
        Kind::Text,
    ),
    field(
        PidAttributeId::GivenName,
        "given_name",
        "/given_name",
        Kind::Text,
    ),
    field(
        PidAttributeId::BirthDate,
        "birth_date",
        "/birthdate",
        Kind::BirthDate,
    ),
    field(
        PidAttributeId::BirthPlace,
        "place_of_birth",
        "/place_of_birth",
        Kind::BirthPlace,
    ),
    field(
        PidAttributeId::Nationality,
        "nationality",
        "/nationalities",
        Kind::Nationalities,
    ),
    field(
        PidAttributeId::ResidentAddress,
        "resident_address",
        "/address/formatted",
        Kind::Address,
    ),
    field(
        PidAttributeId::ResidentCountry,
        "resident_country",
        "/address/country",
        Kind::Country,
    ),
    field(
        PidAttributeId::ResidentState,
        "resident_state",
        "/address/region",
        Kind::Text,
    ),
    field(
        PidAttributeId::ResidentCity,
        "resident_city",
        "/address/locality",
        Kind::Text,
    ),
    field(
        PidAttributeId::ResidentPostalCode,
        "resident_postal_code",
        "/address/postal_code",
        Kind::Text,
    ),
    field(
        PidAttributeId::ResidentStreet,
        "resident_street",
        "/address/street_address",
        Kind::Address,
    ),
    ClaimLocation {
        id: PidAttributeId::ResidentHouseNumber,
        mdoc: None,
        sd_jwt: "/address/house_number",
        kind: Kind::Text,
    },
    field(
        PidAttributeId::PersonalAdministrativeNumber,
        "personal_administrative_number",
        "/personal_administrative_number",
        Kind::Text,
    ),
    field(
        PidAttributeId::Portrait,
        "portrait",
        "/picture",
        Kind::Portrait,
    ),
    field(
        PidAttributeId::FamilyNameBirth,
        "family_name_birth",
        "/birth_family_name",
        Kind::Text,
    ),
    field(
        PidAttributeId::GivenNameBirth,
        "given_name_birth",
        "/birth_given_name",
        Kind::Text,
    ),
    field(PidAttributeId::Sex, "sex", "/sex", Kind::Sex),
    field(
        PidAttributeId::EmailAddress,
        "email_address",
        "/email",
        Kind::Text,
    ),
    field(
        PidAttributeId::MobilePhoneNumber,
        "mobile_phone_number",
        "/phone_number",
        Kind::Text,
    ),
    field(
        PidAttributeId::ExpiryDate,
        "expiry_date",
        "/date_of_expiry",
        Kind::AdministrativeDate,
    ),
    field(
        PidAttributeId::IssuingAuthority,
        "issuing_authority",
        "/issuing_authority",
        Kind::Text,
    ),
    field(
        PidAttributeId::IssuingCountry,
        "issuing_country",
        "/issuing_country",
        Kind::Country,
    ),
    field(
        PidAttributeId::DocumentNumber,
        "document_number",
        "/document_number",
        Kind::Text,
    ),
    field(
        PidAttributeId::IssuingJurisdiction,
        "issuing_jurisdiction",
        "/issuing_jurisdiction",
        Kind::Text,
    ),
    field(
        PidAttributeId::IssuanceDate,
        "issuance_date",
        "/date_of_issuance",
        Kind::AdministrativeDate,
    ),
    field(
        PidAttributeId::TrustAnchor,
        "trust_anchor",
        "/trust_anchor",
        Kind::Text,
    ),
    field(
        PidAttributeId::AttestationLegalCategory,
        "attestation_legal_category",
        "/attestation_legal_category",
        Kind::Text,
    ),
];
