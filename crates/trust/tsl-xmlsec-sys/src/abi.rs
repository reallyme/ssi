// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Single source of truth for the C shim ABI limits and status codes.
//
// This file is compiled into the crate as the `abi` module and is also
// textually included by `build.rs`, which renders every constant below into
// the generated C wrapper. Rust and C therefore cannot disagree on a limit or
// status value. The file must stay free of inner attributes and inner doc
// comments so that both inclusion paths accept it.

include!("generated/abi_symbols_api.rs");
