// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::append_pair;
use zeroize::Zeroizing;

#[test]
fn encodes_form_components_without_reallocating() {
    let mut query = Zeroizing::new(String::with_capacity(128));
    let capacity = query.capacity();
    assert!(append_pair(&mut query, "entity_type", "x +/?é").is_ok());
    assert!(append_pair(&mut query, "entity_type", "a&b").is_ok());
    assert_eq!(
        query.as_str(),
        "entity_type=x+%2B%2F%3F%C3%A9&entity_type=a%26b"
    );
    assert_eq!(query.capacity(), capacity);
    let mut short = Zeroizing::new(String::new());
    assert!(append_pair(&mut short, "sub", "x").is_err());
    assert_eq!(short.capacity(), 0);
}
