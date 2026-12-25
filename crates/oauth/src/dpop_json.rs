// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_oauth::LegacyDpopHeader;

use super::DpopHeader;

impl From<&DpopHeader> for LegacyDpopHeader {
    fn from(value: &DpopHeader) -> Self {
        Self::default()
            .with_typ(value.typ.clone())
            .with_alg(value.alg.clone())
            .with_jwk(value.jwk.clone())
    }
}

impl From<&LegacyDpopHeader> for DpopHeader {
    fn from(wire: &LegacyDpopHeader) -> Self {
        Self {
            typ: wire.typ.as_ref().to_owned(),
            alg: wire.alg.as_ref().to_owned(),
            jwk: (*wire.jwk).clone(),
        }
    }
}
