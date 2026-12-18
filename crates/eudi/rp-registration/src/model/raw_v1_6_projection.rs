// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from identity/eudi/registration/legacy/v1/registration_input.proto.

#[derive(Deserialize, Serialize, Default, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawWalletRelyingPartyV1_6 {
    country: GuardedJsonString,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    email: Option<Vec<GuardedJsonString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identifier: Option<Vec<RawIdentifier>>,
    #[serde(rename = "infoURI", default, skip_serializing_if = "Option::is_none")]
    info_uri: Option<Vec<GuardedJsonString>>,
    #[serde(
        rename = "legalPerson",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    legal_person: Option<RawLegalPerson>,
    #[serde(
        rename = "naturalPerson",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    natural_person: Option<RawNaturalPerson>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    phone: Option<Vec<GuardedJsonString>>,
    #[serde(
        rename = "postalAddress",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    postal_address: Option<Vec<GuardedJsonString>>,
    policy: Vec<RawPolicyV1_6>,
    #[serde(rename = "providerType")]
    provider_type: GuardedJsonString,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    x5c: Option<Vec<GuardedJsonString>>,
    #[serde(rename = "isPSB")]
    is_psb: bool,
    #[serde(rename = "supervisoryAuthority")]
    supervisory_authority: RawSupervisoryAuthority,
    #[serde(rename = "tradeName", default, skip_serializing_if = "Option::is_none")]
    trade_name: Option<GuardedJsonString>,
    #[serde(rename = "registryURI")]
    registry_uri: GuardedJsonString,
    #[serde(rename = "createdAt")]
    created_at: GuardedJsonString,
    #[serde(rename = "revokedAt", default, skip_serializing_if = "Option::is_none")]
    revoked_at: Option<GuardedJsonString>,
    services: Vec<RawServiceV1_6>,
}

#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawServiceV1_6 {
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    status: Option<super::ServiceRegistrationStatus>,
    #[serde(
        rename = "createdAt",
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    created_at: Option<GuardedJsonString>,
    #[serde(
        rename = "suspendedAt",
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    suspended_at: Option<GuardedJsonString>,
    #[serde(
        rename = "revokedAt",
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    revoked_at: Option<GuardedJsonString>,
    #[serde(rename = "serviceTradeName")]
    service_trade_name: GuardedJsonString,
    #[serde(
        rename = "serviceIdentifier",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    service_identifier: Option<GuardedJsonString>,
    #[serde(
        rename = "supportURI",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    support_uri: Option<GuardedJsonString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    email: Option<GuardedJsonString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    phone: Option<GuardedJsonString>,
    #[serde(rename = "srvDescription")]
    service_descriptions: Vec<RawLocalizedTextV1_6>,
    #[serde(
        rename = "intendedUses",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    intended_uses: Option<Vec<RawIntendedUseV1_6>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    entitlements: Option<Vec<GuardedJsonString>>,
    #[serde(
        rename = "subEntitlements",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    sub_entitlements: Option<Vec<GuardedJsonString>>,
    #[serde(
        rename = "providesAttestations",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    provides_attestations: Option<Vec<RawProvidedAttestationV1_6>>,
    #[serde(
        rename = "issuerPolicies",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    issuer_policies: Option<Vec<RawPolicyV1_6>>,
    #[serde(
        rename = "usesIntermediaries",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    uses_intermediaries: Option<Vec<RawServiceReference>>,
    #[serde(rename = "isIntermediary")]
    is_intermediary: bool,
    #[serde(
        rename = "servedWRPServices",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    served_wrp_services: Option<Vec<RawServiceReference>>,
}

#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawIntendedUseV1_6 {
    purpose: Vec<RawLocalizedTextV1_6>,
    #[serde(rename = "privacyPolicy")]
    privacy_policy: Vec<RawPolicyV1_6>,
    #[serde(rename = "intendedUseIdentifier")]
    intended_use_identifier: GuardedJsonString,
    #[serde(rename = "createdAt")]
    created_at: GuardedJsonString,
    #[serde(rename = "revokedAt", default, skip_serializing_if = "Option::is_none")]
    revoked_at: Option<GuardedJsonString>,
    credentials: Vec<RawCredentialV1_6>,
}

#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawLocalizedTextV1_6 {
    lang: GuardedJsonString,
    content: GuardedJsonString,
}

#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawProvidedAttestationV1_6 {
    format: GuardedJsonString,
    #[serde(rename = "type")]
    kind: GuardedJsonString,
    #[serde(
        rename = "trustedAuthorities",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    trusted_authorities: Option<Vec<RawTrustAuthority>>,
}

#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawTrustAuthority {
    #[serde(rename = "frameworkType")]
    framework_type: GuardedJsonString,
    value: GuardedJsonString,
    #[serde(rename = "isLOTE", default, skip_serializing_if = "Option::is_none")]
    is_lote: Option<bool>,
}

#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawServiceReference {
    identifier: RawServiceReferenceIdentifier,
    #[serde(rename = "serviceIdentifier")]
    service_identifier: GuardedJsonString,
    #[serde(rename = "registryURI")]
    registry_uri: GuardedJsonString,
}

#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawIdentifier {
    identifier: GuardedJsonString,
    #[serde(rename = "type")]
    kind: GuardedJsonString,
}

#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawLegalPerson {
    #[serde(
        rename = "establishedByLaw",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    established_by_law: Option<Vec<RawLaw>>,
    #[serde(rename = "legalName")]
    legal_name: Vec<GuardedJsonString>,
}

#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawLaw {
    #[serde(rename = "legislativeIdentifier")]
    legislative_identifier: GuardedJsonString,
    #[serde(
        rename = "legalBasis",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    legal_basis: Option<Vec<GuardedJsonString>>,
}

#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawNaturalPerson {
    #[serde(
        rename = "dateOfBirth",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    date_of_birth: Option<GuardedJsonString>,
    #[serde(rename = "familyName")]
    family_name: GuardedJsonString,
    #[serde(rename = "givenName")]
    given_name: GuardedJsonString,
    #[serde(
        rename = "placeOfBirth",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    place_of_birth: Option<GuardedJsonString>,
}

#[derive(Deserialize, Serialize, Default, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawSupervisoryAuthority {
    country: GuardedJsonString,
    name: GuardedJsonString,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    email: Option<Vec<GuardedJsonString>>,
    #[serde(rename = "formURI", default, skip_serializing_if = "Option::is_none")]
    form_uri: Option<Vec<GuardedJsonString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    phone: Option<Vec<GuardedJsonString>>,
}

#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawPolicyV1_6 {
    #[serde(rename = "policyURI")]
    policy_uri: GuardedJsonString,
    #[serde(rename = "type")]
    kind: GuardedJsonString,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawCredentialV1_6 {
    format: GuardedJsonString,
    meta: BTreeMap<GuardedJsonString, StrictValue>,
    claims: Vec<RawClaimV1_6>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawClaimV1_6 {
    path: Vec<StrictValue>,
}
