// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

include!("proto/section_01.rs");
include!("proto/section_02.rs");

#[cfg(all(kani, feature = "proto"))]
#[path = "proto/proof_tests.rs"]
mod proof_tests;
