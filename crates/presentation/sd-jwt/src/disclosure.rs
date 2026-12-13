// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_credential::{
    LegacyDisclosureItem, LegacyDisclosurePathNode,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::SdJwtVpError;

/// Internal disclosure item (SD-JSON style).
///
/// This is NOT the SD-JWT wire format.
/// It is a reusable internal model.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DisclosureItem {
    /// Canonical claim path disclosed by this item.
    pub claim_path: String,

    /// JCS bytes of the value
    pub value: Vec<u8>,

    /// Random salt used in commitment
    pub salt: Vec<u8>,

    /// Merkle path (bottom-up)
    pub merkle_path: Vec<Vec<u8>>,
}

impl core::fmt::Debug for DisclosureItem {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DisclosureItem")
            .field("claim_path", &"<redacted>")
            .field("value", &"<redacted>")
            .field("salt", &"<redacted>")
            .field("merkle_path", &"<redacted>")
            .finish()
    }
}

impl Serialize for DisclosureItem {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut wire = LegacyDisclosureItem::default().with_claim_path(self.claim_path.as_str());
        wire.value = self.value.iter().copied().map(u32::from).collect();
        wire.salt = self.salt.iter().copied().map(u32::from).collect();
        wire.merkle_path = self
            .merkle_path
            .iter()
            .map(|octets| {
                let mut node = LegacyDisclosurePathNode::default();
                node.octets = octets.iter().copied().map(u32::from).collect();
                node
            })
            .collect();
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DisclosureItem {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = LegacyDisclosureItem::deserialize(deserializer)?;
        Self::from_wire(&wire).map_err(serde::de::Error::custom)
    }
}

impl DisclosureItem {
    fn from_wire(wire: &LegacyDisclosureItem) -> Result<Self, SdJwtVpError> {
        let mut disclosure = Self {
            claim_path: wire.claim_path.as_ref().to_owned(),
            value: Vec::new(),
            salt: Vec::new(),
            merkle_path: Vec::new(),
        };
        disclosure.value = copy_octets(&wire.value)?;
        disclosure.salt = copy_octets(&wire.salt)?;
        disclosure
            .merkle_path
            .try_reserve_exact(wire.merkle_path.len())
            .map_err(|_| SdJwtVpError::InvalidDisclosure)?;
        for node in &wire.merkle_path {
            disclosure.merkle_path.push(copy_octets(&node.octets)?);
        }
        Ok(disclosure)
    }
}

fn copy_octets(octets: &[u32]) -> Result<Vec<u8>, SdJwtVpError> {
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(octets.len())
        .map_err(|_| SdJwtVpError::InvalidDisclosure)?;
    for &octet in octets {
        bytes.push(u8::try_from(octet).map_err(|_| SdJwtVpError::InvalidDisclosure)?);
    }
    Ok(core::mem::take(&mut *bytes))
}
