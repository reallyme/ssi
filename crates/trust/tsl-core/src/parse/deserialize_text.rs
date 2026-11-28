// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::{fmt, ops::Deref};
use reallyme_ssi_proto::GuardedJsonString;
use serde::{de::Visitor, Deserialize, Deserializer};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// XML text keeps the shared wipe owner but requests XML's string framing.
/// JSON's kind-based admission deliberately rejects XML element maps, so its
/// deserialization policy cannot be reused at this boundary.
#[derive(Debug, Zeroize, ZeroizeOnDrop)]
pub(super) struct GuardedXmlText(GuardedJsonString);

impl Deref for GuardedXmlText {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.0.as_str()
    }
}

impl PartialEq<&str> for GuardedXmlText {
    fn eq(&self, other: &&str) -> bool {
        self.as_ref() == *other
    }
}

impl AsRef<str> for GuardedXmlText {
    fn as_ref(&self) -> &str {
        self.0.as_str()
    }
}

impl From<GuardedXmlText> for GuardedJsonString {
    fn from(mut value: GuardedXmlText) -> Self {
        // Keep the decoded allocation under its next owner before this wrapper
        // runs its independently enforced drop cleanup.
        core::mem::take(&mut value.0)
    }
}

impl From<GuardedXmlText> for Zeroizing<String> {
    fn from(mut value: GuardedXmlText) -> Self {
        core::mem::take(&mut value.0).into()
    }
}

impl<'de> Deserialize<'de> for GuardedXmlText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TextVisitor;

        impl Visitor<'_> for TextVisitor {
            type Value = GuardedXmlText;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("XML text")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(GuardedXmlText(value.into()))
            }

            fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
                // Transfer the decoded allocation directly into the wipe owner.
                Ok(GuardedXmlText(value.into()))
            }
        }

        deserializer.deserialize_string(TextVisitor)
    }
}

#[cfg(test)]
#[path = "deserialize_text_tests.rs"]
mod tests;
