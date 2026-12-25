// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::bytes::Buf;
use buffa::{DecodeError, FieldPayload, ProtoString, WirePayload};
use buffa_types::sensitive::SecretString;
use zeroize::{Zeroize, ZeroizeOnDrop};

include!("generated/guarded_json_string_boundary_api.rs");

include!("generated/guarded_json_string_symbols_api.rs");

impl<const LEGACY_LABEL: bool> From<String> for GuardedJsonString<LEGACY_LABEL> {
    fn from(value: String) -> Self {
        Self(value.into())
    }
}

impl<const LEGACY_LABEL: bool> GuardedJsonString<LEGACY_LABEL> {
    // Change only the admission policy after the unit variant has been checked.
    pub(crate) fn into_label<const LABEL: bool>(self) -> GuardedJsonString<LABEL> {
        GuardedJsonString(self.0)
    }

    fn as_str_impl(&self) -> &str {
        self.as_ref()
    }
}
impl<const LEGACY_LABEL: bool> core::borrow::Borrow<str> for GuardedJsonString<LEGACY_LABEL> {
    fn borrow(&self) -> &str {
        self.as_ref()
    }
}
impl<const LEGACY_LABEL: bool> PartialEq<str> for GuardedJsonString<LEGACY_LABEL> {
    fn eq(&self, other: &str) -> bool {
        self.as_ref() == other
    }
}
impl<const LEGACY_LABEL: bool> PartialEq<&str> for GuardedJsonString<LEGACY_LABEL> {
    fn eq(&self, other: &&str) -> bool {
        self.as_ref() == *other
    }
}

impl<const LEGACY_LABEL: bool> AsRef<str> for GuardedJsonString<LEGACY_LABEL> {
    fn as_ref(&self) -> &str {
        self.0.as_ref()
    }
}

impl<const LEGACY_LABEL: bool> core::ops::Deref for GuardedJsonString<LEGACY_LABEL> {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_ref()
    }
}

impl<const LEGACY_LABEL: bool> Zeroize for GuardedJsonString<LEGACY_LABEL> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<const LEGACY_LABEL: bool> ZeroizeOnDrop for GuardedJsonString<LEGACY_LABEL> {}

impl<const LEGACY_LABEL: bool> ProtoString for GuardedJsonString<LEGACY_LABEL> {
    fn from_wire(payload: WirePayload<'_>) -> Result<Self, DecodeError> {
        SecretString::from_wire(payload).map(Self)
    }

    fn decode_length_delimited(payload: &mut FieldPayload<impl Buf>) -> Result<Self, DecodeError> {
        SecretString::decode_length_delimited(payload).map(Self)
    }
}

impl<const LEGACY_LABEL: bool> From<GuardedJsonString<LEGACY_LABEL>>
    for zeroize::Zeroizing<String>
{
    fn from(value: GuardedJsonString<LEGACY_LABEL>) -> Self {
        // Transfer across a legacy adapter without exposing an unowned String.
        // The generated representation wipes its source allocation on drop.
        Self::new(value.as_ref().to_owned())
    }
}

// Preserve comparisons at the public legacy String boundary. These compare
// identifiers, never authenticate cryptographic keys or tags.
impl<const LABEL: bool> PartialEq<GuardedJsonString<LABEL>> for str {
    fn eq(&self, other: &GuardedJsonString<LABEL>) -> bool {
        self == other.as_ref()
    }
}
impl<const LABEL: bool> PartialEq<GuardedJsonString<LABEL>> for &str {
    fn eq(&self, other: &GuardedJsonString<LABEL>) -> bool {
        *self == other.as_ref()
    }
}
impl<const LABEL: bool> PartialEq<GuardedJsonString<LABEL>> for String {
    fn eq(&self, other: &GuardedJsonString<LABEL>) -> bool {
        self.as_str() == other.as_ref()
    }
}
impl<const LABEL: bool> PartialEq<String> for GuardedJsonString<LABEL> {
    fn eq(&self, other: &String) -> bool {
        self.as_ref() == other.as_str()
    }
}

impl<const LABEL: bool> From<&str> for GuardedJsonString<LABEL> {
    fn from(value: &str) -> Self {
        value.to_owned().into()
    }
}
