// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde::{ser::SerializeTuple, Serialize, Serializer};

use crate::generated::legacy_did_attestation::LegacyDataIntegrityPayload;

impl Serialize for LegacyDataIntegrityPayload {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // The suite authenticates this legacy array. Keep this small framing
        // adapter while the schema owns the fields and their protected owners.
        let mut array = serializer.serialize_tuple(2)?;
        array.serialize_element(&self.current_core)?;
        array.serialize_element(&self.created)?;
        array.end()
    }
}
