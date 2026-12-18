// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from identity/eudi/registration/legacy/v1/registration_input.proto.

#[derive(Deserialize, Default, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawWalletRelyingParty {
    #[serde(rename = "isPSB")]
    is_psb: Option<bool>,
    #[serde(rename = "supervisoryAuthority")]
    supervisory_authority: Option<RawSupervisoryAuthority>,
    #[serde(rename = "tradeName")]
    trade_name: GuardedJsonString,
    #[serde(rename = "registryURI")]
    registry_uri: GuardedJsonString,
    services: Vec<RawService>,
    #[serde(default)]
    policy: Vec<RawPolicy>,
    #[serde(rename = "providerType")]
    provider_type: Option<i64>,
    x5c: Option<GuardedJsonString>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawService {
    #[serde(rename = "serviceTradeName")]
    service_trade_name: GuardedJsonString,
    #[serde(rename = "serviceIdentifier")]
    service_identifier: GuardedJsonString,
    #[serde(rename = "supportURI")]
    support_uri: Option<GuardedJsonString>,
    email: Option<GuardedJsonString>,
    phone: Option<GuardedJsonString>,
    #[serde(rename = "srvDescription", default)]
    service_descriptions: Vec<Vec<RawLocalizedText>>,
    #[serde(rename = "intendedUses")]
    intended_uses: Vec<RawIntendedUse>,
    #[serde(default)]
    entitlements: Vec<GuardedJsonString>,
    #[serde(rename = "subEntitlements", default)]
    sub_entitlements: Vec<GuardedJsonString>,
    #[serde(rename = "providesAttestations", default)]
    provides_attestations: Vec<RawProvidedAttestation>,
    #[serde(rename = "usesIntermediaries", default)]
    uses_intermediaries: Vec<RawService>,
    #[serde(rename = "isIntermediary", default)]
    is_intermediary: bool,
    #[serde(rename = "servedWrpServices", default)]
    served_wrp_services: Vec<GuardedJsonString>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawIntendedUse {
    purpose: Vec<RawLocalizedText>,
    #[serde(rename = "privacyPolicy")]
    privacy_policy: Vec<RawPolicy>,
    #[serde(rename = "intendedUseIdentifier")]
    intended_use_identifier: GuardedJsonString,
    #[serde(rename = "createdAt")]
    created_at: Option<GuardedJsonString>,
    #[serde(rename = "revokedAt")]
    revoked_at: Option<GuardedJsonString>,
    credentials: Vec<RawCredential>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(super) struct RawLocalizedText {
    lang: GuardedJsonString,
    content: GuardedJsonString,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawProvidedAttestation {
    format: GuardedJsonString,
    #[serde(rename = "type")]
    kind: GuardedJsonString,
}

#[derive(Deserialize, Default, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawSupervisoryAuthority {
    country: GuardedJsonString,
    name: GuardedJsonString,
    #[serde(default)]
    email: Vec<GuardedJsonString>,
    #[serde(rename = "formURI", default)]
    form_uri: Vec<GuardedJsonString>,
    #[serde(default)]
    phone: Vec<GuardedJsonString>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(super) struct RawPolicy {
    #[serde(rename = "policyURI")]
    pub(super) policy_uri: GuardedJsonString,
    #[serde(rename = "type")]
    pub(super) kind: GuardedJsonString,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawCredential {
    format: GuardedJsonString,
    meta: BTreeMap<GuardedJsonString, StrictValue>,
    claims: Vec<RawClaim>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawClaim {
    path: GuardedJsonString,
}
