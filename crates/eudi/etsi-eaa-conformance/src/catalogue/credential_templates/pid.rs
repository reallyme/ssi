// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::identity::eudi::{
    pid::v1::PidAttributeId,
    v1::{
        EudiCredentialTemplate, EudiCredentialTemplateKind,
        EudiCredentialTemplatePresence as Presence, EudiSdJwtTemplateClaim,
    },
};

use crate::{
    pid_claims::{
        claim_locations::{ClaimLocation, Kind, CLAIMS},
        PORTRAIT_APPLICABILITY_DATE,
    },
    EU_PID_MDOC_TYPE, EU_PID_SD_JWT_VCT,
};

use super::{
    field, mdoc_profile, Encoding, EudiCredentialTemplateField, EudiCredentialTemplateFormat,
    Identifier, Location,
};

const RULEBOOK: &str = concat!(
    "https://github.com/eu-digital-identity-wallet/eudi-doc-attestation-rulebooks-catalog/",
    "blob/288d7b5d0cf6688a844bf596935fd2ae359fc9ba/rulebooks/pid/pid-rulebook.md"
);
const REGULATION: &str = "https://eur-lex.europa.eu/eli/reg_impl/2024/2977/2026-08-11/eng";

pub(super) fn template() -> EudiCredentialTemplate {
    let mdoc_fields = CLAIMS
        .iter()
        .filter_map(|claim| {
            let identifier = claim.mdoc?;
            let location = Location::MdocElementIdentifier(identifier.into());
            Some(pid_field(claim, location, mdoc_encoding(claim.kind)))
        })
        .collect();
    let mut sd_jwt_fields = CLAIMS
        .iter()
        .map(|claim| {
            pid_field(
                claim,
                sd_jwt_location(claim.sd_jwt),
                sd_jwt_encoding(claim.kind),
            )
        })
        .collect::<Vec<_>>();
    // The mdoc MSO carries technical validity outside the issuer namespace.
    // For SD-JWT the rulebook maps it to the standard JWT claims.
    for name in ["/nbf", "/exp"] {
        sd_jwt_fields.push(field(
            sd_jwt_location(name),
            Encoding::JsonNumericDate,
            Presence::Required,
        ));
    }
    let sd_jwt = EudiCredentialTemplateFormat {
        fields: sd_jwt_fields,
        identifier: Some(Identifier::SdJwtVct(EU_PID_SD_JWT_VCT.into())),
        additional_mdoc_namespaces: Vec::new(),
    };
    EudiCredentialTemplate {
        kind: EudiCredentialTemplateKind::NaturalPersonPid.into(),
        rulebook_uri: RULEBOOK.into(),
        regulation_uri: REGULATION.into(),
        formats: vec![
            mdoc_profile(EU_PID_MDOC_TYPE, EU_PID_MDOC_TYPE, mdoc_fields),
            sd_jwt,
        ],
    }
}

fn pid_field(
    claim: &ClaimLocation,
    location: Location,
    encoding: Encoding,
) -> EudiCredentialTemplateField {
    let presence = match claim.id {
        PidAttributeId::FamilyName
        | PidAttributeId::GivenName
        | PidAttributeId::BirthDate
        | PidAttributeId::BirthPlace
        | PidAttributeId::Nationality
        | PidAttributeId::IssuingAuthority
        | PidAttributeId::IssuingCountry => Presence::Required,
        PidAttributeId::Portrait => Presence::RequiredFromDate,
        _ => Presence::Optional,
    };
    let mut field = field(location, encoding, presence);
    if presence == Presence::RequiredFromDate {
        let date = PORTRAIT_APPLICABILITY_DATE;
        field.required_from =
            Some(format!("{:04}-{:02}-{:02}", date.year, date.month, date.day).into());
    }
    field
}

fn sd_jwt_location(pointer: &str) -> Location {
    // The shared PID table contains only literal, unescaped object members.
    let members = pointer.split('/').skip(1).map(Into::into).collect();
    Location::SdJwtClaim(Box::new(EudiSdJwtTemplateClaim { members }))
}

const fn mdoc_encoding(kind: Kind) -> Encoding {
    match kind {
        Kind::Text | Kind::Address | Kind::Country => Encoding::CborUtf8Text150,
        Kind::BirthDate => Encoding::CborFullDate,
        Kind::AdministrativeDate => Encoding::CborFullDateOrTdate,
        Kind::BirthPlace => Encoding::CborPidBirthPlace,
        Kind::Nationalities => Encoding::CborPidNationalities,
        Kind::Portrait => Encoding::CborPidPortrait,
        Kind::Sex => Encoding::CborUnsigned,
    }
}

const fn sd_jwt_encoding(kind: Kind) -> Encoding {
    match kind {
        Kind::Text | Kind::Address | Kind::Country => Encoding::JsonString,
        Kind::BirthDate => Encoding::JsonPidBirthDate,
        Kind::AdministrativeDate => Encoding::JsonCalendarDate,
        Kind::BirthPlace => Encoding::JsonPidBirthPlace,
        Kind::Nationalities => Encoding::JsonPidNationalities,
        Kind::Portrait => Encoding::JsonPidPortrait,
        Kind::Sex => Encoding::JsonUnsigned,
    }
}
