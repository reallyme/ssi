// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[test]
fn schema_admission_requires_nonempty_base64url_members_without_authenticating() {
    for input in ["a.b.c", "_.-._"] {
        assert!(super::is_compact_jws(input));
    }
    for input in ["", "..", "a..c", "a.b.é", "a.b.c=", "a.b.c.d", "a.b.\n"] {
        assert!(!super::is_compact_jws(input));
    }
}
