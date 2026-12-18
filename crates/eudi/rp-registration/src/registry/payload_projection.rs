// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Generated from identity/eudi/registration/legacy/v1/registration_input.proto.

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct SignedWrpArray {
    iss: String,
    iat: i64,
    data: Vec<RawWalletRelyingParty>,
    pagination: Option<Pagination>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct SignedWrpArrayV1_6 {
    iss: String,
    iat: i64,
    data: Vec<RawWalletRelyingPartyV1_6>,
    pagination: Option<Pagination>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct SignedWrp {
    iss: String,
    iat: i64,
    data: RawWalletRelyingParty,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct SignedWrpV1_6 {
    iss: String,
    iat: i64,
    data: RawWalletRelyingPartyV1_6,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct SignedIntendedUseCheck {
    iss: String,
    iat: i64,
    data: IntendedUseCheckData,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct IntendedUseCheckData {
    #[serde(rename = "isRegistered")]
    is_registered: bool,
    details: Option<String>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Pagination {
    next_cursor: Option<String>,
    has_next_page: bool,
}
