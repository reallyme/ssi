// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[path = "commitment/encode_claim_value.rs"]
mod encode_claim_value;
pub(crate) use encode_claim_value::encode as encode_typed_commitment_value;
#[path = "commitment/signature_algorithm.rs"]
mod signature_algorithm;

include!("commitment/section_01.rs");
include!("commitment/section_02.rs");
include!("commitment/section_03.rs");
include!("commitment/section_03_jwk.rs");
include!("commitment/section_04.rs");
