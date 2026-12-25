// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[test]
fn single_wrp_answer_must_register_the_queried_intended_use() -> Result<(), RegistrationError> {
    const ACTIVE_USE_ISSUED_AT: i64 = 1_789_603_200;
    let active_evaluation_time =
        time::OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(ACTIVE_USE_ISSUED_AT + 10);
    let payload = format!(r#"{{"iss":"registry-1","iat":{ACTIVE_USE_ISSUED_AT},"data":{WRP}}}"#);
    authenticate_with(
        ProtocolProfile::Ts5V1_5,
        RegistryPayloadShape::Ts5SignedWrp,
        payload.as_bytes(),
        active_evaluation_time,
        MAX_RESPONSE_AGE_SECONDS,
        Some(RegistryIntendedUseQuery {
            service_id: "service-1",
            intended_use_id: "age-check",
        }),
    )?;
    for (service_id, intended_use_id) in
        [("service-1", "address-check"), ("service-2", "age-check")]
    {
        let error = authenticate_with(
            ProtocolProfile::Ts5V1_5,
            RegistryPayloadShape::Ts5SignedWrp,
            payload.as_bytes(),
            active_evaluation_time,
            MAX_RESPONSE_AGE_SECONDS,
            Some(RegistryIntendedUseQuery {
                service_id,
                intended_use_id,
            }),
        )
        .err();
        assert_eq!(
            error.map(RegistrationError::reason),
            Some(RegistrationErrorReason::SemanticBindingMismatch)
        );
    }
    let check_payload = format!(
        r#"{{"iss":"registry-1","iat":{FIXTURE_ISSUED_AT},"data":{{"isRegistered":true}}}}"#
    );
    let unbindable = authenticate_with(
        ProtocolProfile::Ts5V1_5,
        RegistryPayloadShape::Ts5SignedIntendedUseCheck,
        check_payload.as_bytes(),
        evaluation_time(),
        MAX_RESPONSE_AGE_SECONDS,
        Some(RegistryIntendedUseQuery {
            service_id: "service-1",
            intended_use_id: "age-check",
        }),
    )
    .err();
    assert_eq!(
        unbindable.map(RegistrationError::reason),
        Some(RegistrationErrorReason::PayloadShapeMismatch)
    );
    Ok(())
}

#[test]
fn intended_use_query_enforces_revocation_at_evaluation_time() -> Result<(), RegistrationError> {
    const ISSUED_AT: i64 = 1_789_603_200;
    let evaluation_time =
        time::OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(ISSUED_AT + 10);
    let authenticate = |record: &str| {
        let payload = format!(r#"{{"iss":"registry-1","iat":{ISSUED_AT},"data":{record}}}"#);
        authenticate_with(
            ProtocolProfile::Ts5V1_5,
            RegistryPayloadShape::Ts5SignedWrp,
            payload.as_bytes(),
            evaluation_time,
            MAX_RESPONSE_AGE_SECONDS,
            Some(RegistryIntendedUseQuery {
                service_id: "service-1",
                intended_use_id: "age-check",
            }),
        )
    };

    let revoked = WRP.replace(
        r#""createdAt": "2026-09-17T00:00:00Z""#,
        r#""createdAt": "2026-09-17T00:00:00Z", "revokedAt": "2026-09-17T00:00:05Z""#,
    );
    assert_eq!(
        authenticate(&revoked).err().map(RegistrationError::reason),
        Some(RegistrationErrorReason::SemanticBindingMismatch)
    );

    let future_revocation = WRP.replace(
        r#""createdAt": "2026-09-17T00:00:00Z""#,
        r#""createdAt": "2026-09-17T00:00:00Z", "revokedAt": "2026-09-17T00:00:20Z""#,
    );
    authenticate(&future_revocation)?;
    Ok(())
}

#[test]
fn same_origin_jwks_redirect_to_another_location_is_rejected() {
    for final_url in [
        "https://registry.example/keys/jwks",
        "https://registry.example/jwks?tenant=other",
        "https://registry.example:8443/jwks",
    ] {
        let error = ValidatedJwks::try_new(
            "https://registry.example/jwks",
            final_url,
            1,
            "application/json",
            br#"{"keys":[{"kty":"EC"}]}"#,
        )
        .err();
        assert_eq!(
            error.map(RegistrationError::reason),
            Some(RegistrationErrorReason::SemanticBindingMismatch)
        );
    }
}

#[test]
fn registration_rejects_decoded_duplicates_and_nuls_before_projection() {
    use crate::json::parse_strict;
    for (input, expected) in [
        (
            r#"{"outer":{"name":1,"\u006eame":2}}"#,
            RegistrationErrorReason::DuplicateJsonMember,
        ),
        (
            r#"{"outer":{"name\u0000":1}}"#,
            RegistrationErrorReason::ResourceLimitExceeded,
        ),
        (
            r#"[{"value":"\u0000"}]"#,
            RegistrationErrorReason::ResourceLimitExceeded,
        ),
        (r#"{"a":1}[]"#, RegistrationErrorReason::InvalidJson),
    ] {
        assert_eq!(
            parse_strict(input.as_bytes())
                .err()
                .map(RegistrationError::reason),
            Some(expected)
        );
    }
}

#[test]
fn registration_distinguishes_array_and_object_limits() {
    use crate::json::{parse_strict, MAX_JSON_ITEMS, MAX_JSON_MEMBERS};
    for count in [MAX_JSON_MEMBERS, MAX_JSON_MEMBERS + 1] {
        let fields = (0..count)
            .map(|index| format!(r#""k{index}":false"#))
            .collect::<Vec<_>>()
            .join(",");
        let input = format!("{{{fields}}}");
        let error = parse_strict(input.as_bytes())
            .err()
            .map(RegistrationError::reason);
        assert_eq!(
            error,
            (count > MAX_JSON_MEMBERS).then_some(RegistrationErrorReason::ResourceLimitExceeded)
        );
    }
    for count in [MAX_JSON_ITEMS, MAX_JSON_ITEMS + 1] {
        let input = format!("[{}false]", "false,".repeat(count - 1));
        let error = parse_strict(input.as_bytes())
            .err()
            .map(RegistrationError::reason);
        assert_eq!(
            error,
            (count > MAX_JSON_ITEMS).then_some(RegistrationErrorReason::ResourceLimitExceeded)
        );
    }
}
