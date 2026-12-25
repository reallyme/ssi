// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_credential::{
    LegacyDisclosureItem, LegacyDisclosurePathNode,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::SdJwtVpError;

include!("generated/disclosure_models_api.rs");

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

impl From<&DisclosureItem> for LegacyDisclosureItem {
    fn from(value: &DisclosureItem) -> Self {
        let mut wire = LegacyDisclosureItem::default().with_claim_path(value.claim_path.as_str());
        wire.value = value.value.iter().copied().map(u32::from).collect();
        wire.salt = value.salt.iter().copied().map(u32::from).collect();
        wire.merkle_path = value
            .merkle_path
            .iter()
            .map(|octets| {
                let mut node = LegacyDisclosurePathNode::default();
                node.octets = octets.iter().copied().map(u32::from).collect();
                node
            })
            .collect();
        wire
    }
}

impl TryFrom<&LegacyDisclosureItem> for DisclosureItem {
    type Error = SdJwtVpError;

    fn try_from(wire: &LegacyDisclosureItem) -> Result<Self, Self::Error> {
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
