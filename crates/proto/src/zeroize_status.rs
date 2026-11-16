// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::generated::proto::identity::status::v1 as pb;
use zeroize::Zeroize;

/// Recursively clear identifying status-list fields and signature bytes.
pub fn zeroize_status_list(list: &mut pb::StatusList) {
    list.zeroize();
}

#[cfg(test)]
#[path = "zeroize_status_tests.rs"]
mod tests;
