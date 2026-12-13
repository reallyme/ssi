// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeSet;
use std::fmt::Formatter;

use reallyme_ssi_proto::generated::legacy_jades::LegacyJadesProtectedHeader;
use reallyme_ssi_proto::GuardedJsonString;
use serde::de::{IgnoredAny, MapAccess, Visitor};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub(crate) use reallyme_ssi_proto::generated::legacy_jades::LegacyJadesDigestReference as DigestReferenceJson;

use crate::{JadesError, JadesErrorReason, JadesSignatureAlgorithm};

const MAX_PROTECTED_PARAMETERS: usize = 32;
const MAX_PROTECTED_PARAMETER_NAME_BYTES: usize = 64;

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct ProtectedHeader(LegacyJadesProtectedHeader);

impl core::ops::Deref for ProtectedHeader {
    type Target = LegacyJadesProtectedHeader;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl ProtectedHeader {
    pub(crate) fn signature_algorithm(&self) -> Result<JadesSignatureAlgorithm, JadesError> {
        match self.algorithm.as_deref() {
            Some("ES256") => Ok(JadesSignatureAlgorithm::Es256),
            Some("EdDSA") => Ok(JadesSignatureAlgorithm::EdDsa),
            Some(_) => Err(JadesError::new(
                JadesErrorReason::UnsupportedSignatureAlgorithm,
            )),
            None => Err(JadesError::new(JadesErrorReason::InvalidProtectedHeader)),
        }
    }

    /// Reports whether the protected header identifies the signing
    /// certificate through one of the mechanisms permitted by JAdES.
    ///
    /// ETSI TS 119 182-1 v1.2.1 clause 5.1.7 requires at least one of
    /// `x5t#S256`, `x5c`, `sigX5ts`, or `x5t#o` in the protected header. An
    /// `x5c` chain is therefore a standards-defined certificate identifier;
    /// its trust and signature binding are still validated separately.
    pub(crate) fn has_signing_certificate_reference(&self) -> bool {
        self.x5t_s256.is_some()
            || self.x5c.is_set()
            || self.x5t_o.is_set()
            || self.sig_x5ts.is_set()
    }
}

struct ProtectedHeaderVisitor;

impl<'de> Visitor<'de> for ProtectedHeaderVisitor {
    type Value = ();

    fn expecting(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a bounded JAdES protected-header object")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut seen = BTreeSet::new();

        while let Some(key) = map.next_key::<GuardedJsonString>()? {
            // These members require a signing-input, remote-key, compression,
            // or SHA-1 policy outside the supported certificate-bound profile.
            // TS 119 182-1 clause 5.1.6 prohibits SHA-1 `x5t`; RFC 7515
            // critical extensions and RFC 7797 payloads require processing
            // that this compact certificate-bound verifier does not provide.
            let forbidden = matches!(
                key.as_ref(),
                "x5t" | "b64" | "crit" | "jku" | "x5u" | "jwk" | "zip" | "sigD"
            );
            if key.len() > MAX_PROTECTED_PARAMETER_NAME_BYTES
                || seen.len() >= MAX_PROTECTED_PARAMETERS
                || !seen.insert(key)
            {
                return Err(serde::de::Error::custom("invalid protected header"));
            }

            let _ = map.next_value::<IgnoredAny>()?;
            if forbidden {
                return Err(serde::de::Error::custom("invalid protected header"));
            }
        }

        Ok(())
    }
}

pub(crate) fn parse_protected_header(value: &[u8]) -> Result<ProtectedHeader, JadesError> {
    // Check bounded framing and profile directives before constructing any
    // header. The generated decoder then owns every partial certificate list
    // and digest reference, including on malformed later members.
    let invalid = || JadesError::new(JadesErrorReason::InvalidProtectedHeader);
    let mut decoder = serde_json::Deserializer::from_slice(value);
    serde::Deserializer::deserialize_map(&mut decoder, ProtectedHeaderVisitor)
        .map_err(|_| invalid())?;
    decoder.end().map_err(|_| invalid())?;
    serde_json::from_slice(value)
        .map(ProtectedHeader)
        .map_err(|_| invalid())
}

#[cfg(test)]
#[path = "header_tests.rs"]
mod tests;
