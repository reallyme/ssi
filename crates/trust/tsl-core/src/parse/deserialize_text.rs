// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::GuardedXmlText;
use core::{fmt, ops::Deref};
use reallyme_ssi_proto::GuardedJsonString;
use zeroize::Zeroizing;

impl fmt::Debug for GuardedXmlText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("GuardedXmlText(<redacted>)")
    }
}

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

#[cfg(test)]
#[path = "deserialize_text_tests.rs"]
mod tests;
