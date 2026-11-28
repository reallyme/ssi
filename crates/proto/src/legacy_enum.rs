// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Trait adapters delegate all legacy labels and ordinals to generated metadata.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

macro_rules! legacy_enum {
    ($type:path) => {
        impl Serialize for $type {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                self.serialize_legacy(serializer)
            }
        }
        impl<'de> Deserialize<'de> for $type {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                Self::deserialize_legacy(deserializer)
            }
        }
    };
}
legacy_enum!(crate::generated::legacy_did_validation::DidValidationCode);
legacy_enum!(crate::generated::legacy_did_validation::DidValidationLocation);
legacy_enum!(crate::generated::legacy_revocation::SoftFailMode);
legacy_enum!(crate::generated::legacy_revocation::RevocationSource);
