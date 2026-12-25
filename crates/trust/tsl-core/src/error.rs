// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

include!("generated/error_models_api.rs");

include!("error/reasons.rs");

include!("error/map_to_proto.rs");

#[cfg(test)]
#[path = "error_proto_error_tests.rs"]
mod proto_error_tests;
