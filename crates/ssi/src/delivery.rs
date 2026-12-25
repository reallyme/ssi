// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

include!("generated/delivery_symbols_api.rs");

/// Contact-card delivery helpers.
pub mod contact {
    include!("generated/delivery_contact_api.rs");
}

/// SIOP delivery helpers.
pub mod siop {
    include!("generated/delivery_siop_api.rs");
}

/// Web delivery helpers.
pub mod web {
    include!("generated/delivery_web_api.rs");
}
