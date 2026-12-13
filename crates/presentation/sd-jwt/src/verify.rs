// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

mod resolve_holder_jwk;
use resolve_holder_jwk::jwk_for_public_key_for_jwt_alg;

include!("verify/verified_disclosure.rs");
include!("verify/section_01.rs");
include!("verify/section_02.rs");
include!("verify/section_03.rs");
