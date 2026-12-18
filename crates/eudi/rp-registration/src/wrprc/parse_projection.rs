// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from identity/eudi/registration/legacy/v1/registration_input.proto.

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawWrprc {
    name: GuardedJsonString,
    sub: GuardedJsonString,
    sub_ln: Option<GuardedJsonString>,
    given_name: Option<GuardedJsonString>,
    family_name: Option<GuardedJsonString>,
    country: GuardedJsonString,
    registry_uri: GuardedJsonString,
    srv_description: StrictValue,
    entitlements: StrictValue,
    privacy_policy: StrictValue,
    info_uri: StrictValue,
    support_uri: StrictValue,
    supervisory_authority: StrictValue,
    policy_id: Vec<GuardedJsonString>,
    certificate_policy: GuardedJsonString,
    iat: u64,
    exp: u64,
    status: RawStatus,
    purpose: StrictValue,
    intended_use_id: Option<GuardedJsonString>,
    credentials: Vec<RawWrprcCredential>,
    provides_attestations: Option<StrictValue>,
    intermediary: Option<RawIntermediary>,
    act: Option<RawIntermediary>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawStatus {
    status_list: RawStatusList,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawStatusList {
    idx: u64,
    uri: GuardedJsonString,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawWrprcCredential {
    format: GuardedJsonString,
    meta: BTreeMap<GuardedJsonString, StrictValue>,
    claims: Vec<RawWrprcClaim>,
}

#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawWrprcClaim {
    path: GuardedJsonString,
}

#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawIntermediary {
    sub: GuardedJsonString,
    name: GuardedJsonString,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawSignedLocalizedText {
    lang: GuardedJsonString,
    content: GuardedJsonString,
}
