// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::GuardedXmlText;
use reallyme_ssi_proto::GuardedJsonString;
use serde::Deserialize;
use zeroize::Zeroize;

#[derive(Debug, Deserialize)]
struct Element {
    #[serde(rename = "@language")]
    language: GuardedXmlText,
    #[serde(rename = "$text")]
    text: GuardedXmlText,
}

#[test]
fn xml_attributes_entities_and_text_keep_guarded_ownership() -> Result<(), quick_xml::DeError> {
    let decoded: Element =
        quick_xml::de::from_str(r#"<Name language="en">Research &amp; Services</Name>"#)?;
    assert_eq!(decoded.language.as_ref(), "en");
    assert_eq!(decoded.text.as_ref(), "Research & Services");
    let mut text = GuardedJsonString::from(decoded.text);
    text.zeroize();
    assert!(text.is_empty());
    Ok(())
}

#[test]
fn xml_scalar_lexemes_remain_text() -> Result<(), quick_xml::DeError> {
    for input in ["42", "true", "null"] {
        let decoded: GuardedXmlText = quick_xml::de::from_str(input)?;
        assert_eq!(decoded.as_ref(), input);
    }
    Ok(())
}

#[test]
fn xml_text_rejects_nested_elements() {
    assert!(quick_xml::de::from_str::<GuardedXmlText>(
        "<Name><Nested>untrusted text</Nested></Name>"
    )
    .is_err());
}

#[test]
fn xml_text_debug_is_redacted() -> Result<(), quick_xml::DeError> {
    let decoded: GuardedXmlText = quick_xml::de::from_str("private-text-marker")?;
    assert!(!format!("{decoded:?}").contains("private-text-marker"));
    Ok(())
}
