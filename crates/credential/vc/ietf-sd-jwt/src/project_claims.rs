// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::guard_json::JsonValueOwner;
use envelopes_jwk::Jwk;
use reallyme_ssi_proto::generated::legacy_credential::SdJwtConfirmation;
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use serde_json::Value;

use crate::IetfSdJwtVcError;

pub(crate) fn confirmation_claim(jwk: &Jwk) -> Result<Value, IetfSdJwtVcError> {
    let value =
        JsonValueOwner::new(serde_json::to_value(jwk).map_err(|_| IetfSdJwtVcError::InvalidInput)?);
    let generated = LegacyJsonValue::from_json_value(&value);
    let mut bytes = identity_core_primitives::encode_json::encode_guarded_json(&generated)
        .map_err(|_| IetfSdJwtVcError::InvalidInput)?;
    let confirmation = SdJwtConfirmation {
        jwk: core::mem::take(&mut *bytes).into(),
    };
    serde_json::to_value(&confirmation).map_err(|_| IetfSdJwtVcError::InvalidInput)
}
