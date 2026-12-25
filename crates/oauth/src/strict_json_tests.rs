// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{validate_strict_json, MAX_JSON_BYTES};

#[test]
fn rejects_ambiguous_members_nonfinite_numbers_and_trailing_data() {
    for input in [
        r#"{"a":[{"key":1,"\u006bey":2}]}"#,
        r#"{"x":0,"x":1}"#,
        "1e99999",
        "true false",
        r#""\uD800""#,
    ] {
        assert!(validate_strict_json(input.as_bytes()).is_err());
    }
    assert!(validate_strict_json(br#"[{"key":1},{"key":2}]"#).is_ok());
}

#[test]
fn enforces_protocol_limits_including_empty_nested_containers() {
    for (depth, accepted) in [(32, true), (33, false)] {
        let arrays = ["[".repeat(depth), "]".repeat(depth)].concat();
        assert_eq!(validate_strict_json(arrays.as_bytes()).is_ok(), accepted);
    }
    for (count, accepted) in [(256, true), (257, false)] {
        let array = format!(
            "[{}]",
            std::iter::repeat_n("0", count)
                .collect::<Vec<_>>()
                .join(",")
        );
        let entries = (0..count)
            .map(|i| format!(r#""k{i}":0"#))
            .collect::<Vec<_>>();
        let object = format!("{{{}}}", entries.join(","));
        for input in [array, object] {
            assert_eq!(validate_strict_json(input.as_bytes()).is_ok(), accepted);
        }
    }
    let mut bytes = vec![b'0'];
    bytes.resize(MAX_JSON_BYTES, b' ');
    assert!(validate_strict_json(&bytes).is_ok());
    bytes.push(b' ');
    assert!(validate_strict_json(&bytes).is_err());
}
