// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Coverage for the Commission catalogue's base wire templates.

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "missing or substituted fields must fail the normative template assertions"
)]

use std::collections::{BTreeMap, BTreeSet};

use buffa::Message;
use reallyme_etsi_eaa_conformance::catalogue::commission_credential_templates;
use reallyme_ssi_proto::generated::proto::identity::eudi::v1::{
    eudi_credential_template_field::Location, eudi_credential_template_format::Identifier,
    EudiCredentialTemplate, EudiCredentialTemplateEncoding as Encoding,
    EudiCredentialTemplateField, EudiCredentialTemplateKind as Kind,
    EudiCredentialTemplatePresence as Presence, EudiMdocTemplateFieldFamily,
};

fn named_mdoc_fields(
    fields: &[EudiCredentialTemplateField],
) -> BTreeMap<&str, &EudiCredentialTemplateField> {
    fields
        .iter()
        .filter_map(|field| match field.location.as_ref()? {
            Location::MdocElementIdentifier(name) => Some((name.as_ref(), field)),
            Location::SdJwtClaim(_) | Location::MdocFieldFamily(_) => None,
        })
        .collect()
}

fn required_names<'a>(
    fields: &BTreeMap<&'a str, &EudiCredentialTemplateField>,
) -> BTreeSet<&'a str> {
    fields
        .iter()
        .filter_map(|(&name, field)| {
            (field.presence.as_known() == Some(Presence::Required)).then_some(name)
        })
        .collect()
}

#[test]
fn catalogue_covers_both_rulebooks_and_round_trips_generated_bindings() {
    let templates = commission_credential_templates();
    let [pid, mdl] = templates.as_slice() else {
        panic!("the pinned Commission catalogue has PID and mDL");
    };
    assert_eq!(pid.kind.as_known(), Some(Kind::NaturalPersonPid));
    assert_eq!(mdl.kind.as_known(), Some(Kind::MobileDrivingLicence));
    assert!(pid
        .rulebook_uri
        .as_ref()
        .ends_with("/rulebooks/pid/pid-rulebook.md"));
    assert!(mdl
        .rulebook_uri
        .as_ref()
        .ends_with("/rulebooks/mdl/mdl-rulebook.md"));
    assert_eq!(
        pid.regulation_uri.as_ref(),
        "https://eur-lex.europa.eu/eli/reg_impl/2024/2977/2026-08-11/eng"
    );
    assert_eq!(
        mdl.regulation_uri.as_ref(),
        "https://eur-lex.europa.eu/eli/reg_impl/2026/2266/oj/eng"
    );
    for template in [pid, mdl] {
        let binary = template.try_encode_to_vec().expect("template encodes");
        let binary_template = EudiCredentialTemplate::decode_from_slice(&binary)
            .expect("generated binary template decodes");
        assert_eq!(&binary_template, template);
        let json = serde_json::to_vec(template).expect("generated ProtoJSON template encodes");
        let json_template = serde_json::from_slice::<EudiCredentialTemplate>(&json)
            .expect("generated ProtoJSON template decodes");
        assert_eq!(&json_template, template);
    }
}

#[test]
fn pid_template_lists_rulebook_fields_and_distinguishes_the_wire_formats() {
    let templates = commission_credential_templates();
    let pid = &templates[0];
    let [mdoc, sd_jwt] = pid.formats.as_slice() else {
        panic!("the rulebook defines two PID formats");
    };
    let Some(Identifier::MsoMdoc(mdoc_id)) = mdoc.identifier.as_ref() else {
        panic!("the first PID realization is an mdoc");
    };
    assert_eq!(mdoc_id.document_type.as_ref(), "eu.europa.ec.eudi.pid.1");
    assert_eq!(mdoc_id.issuer_namespace.as_ref(), "eu.europa.ec.eudi.pid.1");
    let Some(Identifier::SdJwtVct(vct)) = sd_jwt.identifier.as_ref() else {
        panic!("the second PID realization is an SD-JWT VC");
    };
    assert_eq!(vct.as_ref(), "urn:eudi:pid:1");

    assert!(mdoc.additional_mdoc_namespaces.is_empty());
    assert!(sd_jwt.additional_mdoc_namespaces.is_empty());
    let mdoc_fields = named_mdoc_fields(&mdoc.fields);
    assert_eq!(mdoc.fields.len(), 26);
    assert_eq!(mdoc_fields.len(), mdoc.fields.len());
    assert_eq!(
        mdoc_fields.keys().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "family_name",
            "given_name",
            "birth_date",
            "place_of_birth",
            "nationality",
            "portrait",
            "resident_address",
            "resident_country",
            "resident_state",
            "resident_city",
            "resident_postal_code",
            "resident_street",
            "personal_administrative_number",
            "family_name_birth",
            "given_name_birth",
            "sex",
            "email_address",
            "mobile_phone_number",
            "expiry_date",
            "issuing_authority",
            "issuing_country",
            "document_number",
            "issuing_jurisdiction",
            "issuance_date",
            "trust_anchor",
            "attestation_legal_category",
        ])
    );
    assert_eq!(
        required_names(&mdoc_fields),
        BTreeSet::from([
            "family_name",
            "given_name",
            "birth_date",
            "place_of_birth",
            "nationality",
            "issuing_authority",
            "issuing_country",
        ])
    );
    assert_eq!(
        mdoc_fields["birth_date"].encoding.as_known(),
        Some(Encoding::CborFullDate)
    );
    assert_eq!(
        mdoc_fields["family_name"].encoding.as_known(),
        Some(Encoding::CborUtf8Text150)
    );
    assert_eq!(
        mdoc_fields["issuance_date"].encoding.as_known(),
        Some(Encoding::CborFullDateOrTdate)
    );
    assert_eq!(
        mdoc_fields["nationality"].encoding.as_known(),
        Some(Encoding::CborPidNationalities)
    );
    assert_transition(mdoc_fields["portrait"], Encoding::CborPidPortrait);

    let sd_jwt_fields = sd_jwt
        .fields
        .iter()
        .map(|field| {
            let Some(Location::SdJwtClaim(path)) = field.location.as_ref() else {
                panic!("SD-JWT fields use literal JSON members");
            };
            let members: Vec<&str> = path.members.iter().map(AsRef::as_ref).collect();
            (members, field)
        })
        .collect::<BTreeMap<_, _>>();
    assert_eq!(sd_jwt.fields.len(), 29);
    assert_eq!(sd_jwt_fields.len(), sd_jwt.fields.len());
    assert_eq!(
        sd_jwt_fields
            .keys()
            .map(Vec::as_slice)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            &["family_name"][..],
            &["given_name"],
            &["birthdate"],
            &["place_of_birth"],
            &["nationalities"],
            &["picture"],
            &["address", "formatted"],
            &["address", "country"],
            &["address", "region"],
            &["address", "locality"],
            &["address", "postal_code"],
            &["address", "street_address"],
            &["address", "house_number"],
            &["personal_administrative_number"],
            &["birth_family_name"],
            &["birth_given_name"],
            &["sex"],
            &["email"],
            &["phone_number"],
            &["date_of_expiry"],
            &["issuing_authority"],
            &["issuing_country"],
            &["document_number"],
            &["issuing_jurisdiction"],
            &["date_of_issuance"],
            &["trust_anchor"],
            &["attestation_legal_category"],
            &["nbf"],
            &["exp"],
        ])
    );
    assert_eq!(
        sd_jwt_fields[&["address", "house_number"][..]]
            .presence
            .as_known(),
        Some(Presence::Optional)
    );
    assert_eq!(
        sd_jwt_fields
            .iter()
            .filter_map(|(path, field)| {
                (field.presence.as_known() == Some(Presence::Required)).then_some(path.as_slice())
            })
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            &["family_name"][..],
            &["given_name"],
            &["birthdate"],
            &["place_of_birth"],
            &["nationalities"],
            &["issuing_authority"],
            &["issuing_country"],
            &["nbf"],
            &["exp"],
        ])
    );
    assert_eq!(
        sd_jwt_fields[&["birthdate"][..]].encoding.as_known(),
        Some(Encoding::JsonPidBirthDate)
    );
    assert_eq!(
        sd_jwt_fields[&["date_of_expiry"][..]].encoding.as_known(),
        Some(Encoding::JsonCalendarDate)
    );
    for claim in ["nbf", "exp"] {
        let field = sd_jwt_fields[&[claim][..]];
        assert_eq!(field.encoding.as_known(), Some(Encoding::JsonNumericDate));
        assert_eq!(field.presence.as_known(), Some(Presence::Required));
    }
    assert_transition(sd_jwt_fields[&["picture"][..]], Encoding::JsonPidPortrait);
}

fn assert_transition(field: &EudiCredentialTemplateField, encoding: Encoding) {
    assert_eq!(field.encoding.as_known(), Some(encoding));
    assert_eq!(field.presence.as_known(), Some(Presence::RequiredFromDate));
    assert_eq!(field.required_from.as_deref(), Some("2028-08-11"));
}

#[test]
fn mobile_licence_uses_iso_mdoc_with_the_regulations_issuer_field_adaptations() {
    let templates = commission_credential_templates();
    let mdl = &templates[1];
    let [format] = mdl.formats.as_slice() else {
        panic!("the Commission mDL rulebook defines one realization");
    };
    let Some(Identifier::MsoMdoc(identifier)) = format.identifier.as_ref() else {
        panic!("mDL must use ISO mdoc");
    };
    assert_eq!(identifier.document_type.as_ref(), "org.iso.18013.5.1.mDL");
    assert_eq!(identifier.issuer_namespace.as_ref(), "org.iso.18013.5.1");

    let named = named_mdoc_fields(&format.fields);
    assert_eq!(named.len(), 31);
    assert_eq!(format.fields.len(), 33);
    assert_eq!(
        named
            .iter()
            .filter_map(|(&name, field)| {
                (field.presence.as_known() == Some(Presence::Optional)).then_some(name)
            })
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "administrative_number",
            "sex",
            "height",
            "weight",
            "eye_colour",
            "hair_colour",
            "resident_address",
            "portrait_capture_date",
            "age_in_years",
            "age_birth_year",
            "issuing_jurisdiction",
            "nationality",
            "resident_city",
            "resident_state",
            "resident_postal_code",
            "resident_country",
            "family_name_national_character",
            "given_name_national_character",
            "signature_usual_mark",
        ])
    );
    assert_eq!(
        required_names(&named),
        BTreeSet::from([
            "family_name",
            "given_name",
            "birth_date",
            "birth_place",
            "issue_date",
            "expiry_date",
            "issuing_country",
            "issuing_authority",
            "document_number",
            "portrait",
            "driving_privileges",
            "un_distinguishing_sign",
        ])
    );
    assert_eq!(
        named["family_name"].encoding.as_known(),
        Some(Encoding::CborLatin1Text150)
    );
    for name in ["issue_date", "expiry_date"] {
        assert_eq!(
            named[name].encoding.as_known(),
            Some(Encoding::CborFullDate)
        );
    }
    assert_eq!(
        named["portrait_capture_date"].encoding.as_known(),
        Some(Encoding::CborTdate)
    );
    assert_eq!(
        named["driving_privileges"].encoding.as_known(),
        Some(Encoding::CborMdlDrivingPrivileges)
    );

    let [european] = format.additional_mdoc_namespaces.as_slice() else {
        panic!("Annex I adds one issuer namespace");
    };
    assert_eq!(european.issuer_namespace.as_ref(), "org.iso.18013.5.1.EU");
    assert_eq!(european.fields.len(), 2);
    let european_fields = named_mdoc_fields(&european.fields);
    assert_eq!(european_fields.len(), 2);
    assert_eq!(
        required_names(&european_fields),
        BTreeSet::from(["driving_privileges_eu"])
    );
    assert_eq!(
        european_fields["driving_privileges_eu"].encoding.as_known(),
        Some(Encoding::CborMdlEuDrivingPrivileges)
    );
    assert_eq!(
        european_fields["administrative_information"]
            .encoding
            .as_known(),
        Some(Encoding::CborText)
    );
    assert!(!named.contains_key("age_over_NN"));
    assert!(!named.contains_key("biometric_template_xx"));
    let families = format
        .fields
        .iter()
        .filter_map(|field| {
            let Location::MdocFieldFamily(family) = field.location.as_ref()? else {
                return None;
            };
            assert_eq!(field.presence.as_known(), Some(Presence::Optional));
            Some((family.as_known(), field.encoding.as_known()))
        })
        .collect::<Vec<_>>();
    assert_eq!(
        families,
        [
            (
                Some(EudiMdocTemplateFieldFamily::AgeOverThreshold),
                Some(Encoding::CborBoolean)
            ),
            (
                Some(EudiMdocTemplateFieldFamily::BiometricTemplate),
                Some(Encoding::CborBytes)
            ),
        ]
    );
}
