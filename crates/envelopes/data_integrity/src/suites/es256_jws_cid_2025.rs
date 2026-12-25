// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `es256-jws-cid-2025` Data Integrity cryptosuite.

include!("generated/es256_jws_cid_2025_symbols_api.rs");

include!("generated/es256_jws_cid_2025_models_api.rs");

#[path = "es256_jws_cid_2025/source/mod.rs"]
mod source;

pub use source::{sign_es256_jws_cid_2025, verify_es256_jws_cid_2025, Es256JwsCid2025Error};
