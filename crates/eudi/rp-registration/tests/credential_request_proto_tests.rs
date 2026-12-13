// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generated registration request admission and scope comparison.

use reallyme_eudi_rp_registration::{
    CredentialRequest, RegistrationError, RegistrationErrorReason,
};
use reallyme_ssi_proto::generated::legacy_registration as wire;
use wire::__buffa::oneof::credential_metadata::Kind;

const PID_VCT: &str = "urn:example:pid";
const PID_DOCTYPE: &str = "eu.europa.ec.eudi.pid.1";
const FAMILY_NAME: &str = r#"["family_name"]"#;
const MDOC_FAMILY_NAME: &str = r#"["eu.europa.ec.eudi.pid.1","family_name"]"#;
const MAX_ITEMS: usize = 128;
const TOO_MANY_ITEMS: usize = MAX_ITEMS + 1;

fn claims(paths: &[&str]) -> Vec<wire::LegacyClaimPath> {
    paths
        .iter()
        .map(|&path| wire::LegacyClaimPath::default().with_path(path))
        .collect()
}

fn sd_jwt(vcts: &[&str], paths: &[&str]) -> wire::LegacyCredentialRequest {
    let metadata = wire::DcSdJwtMetadata::default()
        .with_vct_values(vcts.iter().map(|&value| value.into()).collect::<Vec<_>>());
    wire::LegacyCredentialRequest::default()
        .with_format("dc+sd-jwt")
        .with_meta(wire::CredentialMetadata::default().with_kind(Kind::DcSdJwt(Box::new(metadata))))
        .with_claims(claims(paths))
}

fn mdoc(doctype: &str, paths: &[&str]) -> wire::LegacyCredentialRequest {
    let metadata = wire::MsoMdocMetadata::default().with_doctype_value(doctype);
    wire::LegacyCredentialRequest::default()
        .with_format("mso_mdoc")
        .with_meta(wire::CredentialMetadata::default().with_kind(Kind::MsoMdoc(Box::new(metadata))))
        .with_claims(claims(paths))
}

fn rejection(request: &wire::LegacyCredentialRequest) -> Option<RegistrationErrorReason> {
    CredentialRequest::try_from(request)
        .err()
        .map(RegistrationError::reason)
}

#[test]
fn generated_requests_round_trip_and_compare_against_registered_scope(
) -> Result<(), RegistrationError> {
    let registered = CredentialRequest::from_json(
        br#"{"format":"dc+sd-jwt","meta":{"vct_values":["urn:example:pid","urn:example:age"]},"claims":[{"path":"[\"family_name\"]"},{"path":"[\"birth_date\"]"}]}"#,
    )?;
    let sd_jwt_request = sd_jwt(&[PID_VCT], &[FAMILY_NAME]);
    let requested = CredentialRequest::try_from(&sd_jwt_request)?;
    assert_eq!(
        wire::LegacyCredentialRequest::from(&requested),
        sd_jwt_request
    );
    assert!(registered.authorizes_requested(&requested));
    assert!(
        !registered.authorizes_requested(&CredentialRequest::try_from(&sd_jwt(
            &[PID_VCT],
            &[FAMILY_NAME, r#"["portrait"]"#],
        ))?)
    );
    assert!(
        !registered.authorizes_requested(&CredentialRequest::try_from(&sd_jwt(
            &["urn:example:other"],
            &[FAMILY_NAME],
        ))?)
    );

    let mdoc_request = mdoc(PID_DOCTYPE, &[MDOC_FAMILY_NAME]);
    let requested = CredentialRequest::try_from(&mdoc_request)?;
    assert_eq!(
        wire::LegacyCredentialRequest::from(&requested),
        mdoc_request
    );
    assert!(requested.authorizes_requested(&CredentialRequest::try_from(&mdoc_request)?));
    assert!(
        !requested.authorizes_requested(&CredentialRequest::try_from(&mdoc(
            "org.example.other",
            &[MDOC_FAMILY_NAME],
        ))?)
    );
    Ok(())
}

#[test]
fn generated_requests_require_matching_nonempty_metadata() {
    let missing_metadata = wire::LegacyCredentialRequest::default()
        .with_format("dc+sd-jwt")
        .with_claims(claims(&[FAMILY_NAME]));
    let malformed = [
        (
            missing_metadata.clone(),
            RegistrationErrorReason::MissingField,
        ),
        (
            missing_metadata.with_meta(wire::CredentialMetadata::default()),
            RegistrationErrorReason::MissingField,
        ),
        (
            mdoc(PID_DOCTYPE, &[MDOC_FAMILY_NAME]).with_format("dc+sd-jwt"),
            RegistrationErrorReason::SemanticBindingMismatch,
        ),
        (
            sd_jwt(&[PID_VCT], &[FAMILY_NAME]).with_format("jwt_vc_json"),
            RegistrationErrorReason::SemanticBindingMismatch,
        ),
        (
            sd_jwt(&[], &[FAMILY_NAME]),
            RegistrationErrorReason::ResourceLimitExceeded,
        ),
        (
            sd_jwt(&[""], &[FAMILY_NAME]),
            RegistrationErrorReason::InvalidField,
        ),
        (
            mdoc("\0", &[MDOC_FAMILY_NAME]),
            RegistrationErrorReason::InvalidField,
        ),
    ];
    for (request, reason) in malformed {
        assert_eq!(rejection(&request), Some(reason));
    }
}

#[test]
fn generated_requests_reject_missing_malformed_and_duplicate_paths() {
    let malformed = [
        (&[][..], RegistrationErrorReason::ResourceLimitExceeded),
        (&["{}"], RegistrationErrorReason::InvalidClaimPath),
        (&["[-1]"], RegistrationErrorReason::InvalidClaimPath),
        (
            &[FAMILY_NAME, FAMILY_NAME],
            RegistrationErrorReason::InvalidField,
        ),
    ];
    for (paths, reason) in malformed {
        assert_eq!(rejection(&sd_jwt(&[PID_VCT], paths)), Some(reason));
    }
}

#[test]
fn generated_requests_enforce_the_same_collection_limits() -> Result<(), RegistrationError> {
    let paths: Vec<_> = (0..MAX_ITEMS).map(|index| format!("[{index}]")).collect();
    let paths: Vec<_> = paths.iter().map(String::as_str).collect();
    let vcts: Vec<_> = (0..MAX_ITEMS)
        .map(|index| format!("urn:example:pid:{index}"))
        .collect();
    let vcts: Vec<_> = vcts.iter().map(String::as_str).collect();
    let request = sd_jwt(&vcts, &paths);
    assert_eq!(
        CredentialRequest::try_from(&request)?.claims().len(),
        MAX_ITEMS
    );

    let too_many_paths = vec![FAMILY_NAME; TOO_MANY_ITEMS];
    let too_many_vcts = vec![PID_VCT; TOO_MANY_ITEMS];
    for request in [
        sd_jwt(&[PID_VCT], &too_many_paths),
        sd_jwt(&too_many_vcts, &[FAMILY_NAME]),
    ] {
        assert_eq!(
            rejection(&request),
            Some(RegistrationErrorReason::ResourceLimitExceeded)
        );
    }
    Ok(())
}
