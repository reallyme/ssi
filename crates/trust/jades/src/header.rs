// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::json::{decode, CodecJsonLimits};
use reallyme_codec_proto::generated::proto::reallyme::codec::v1::codec_json_value::Kind;
use reallyme_ssi_proto::generated::legacy_jades::LegacyJadesProtectedHeader;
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

pub(crate) fn parse_protected_header(value: &[u8]) -> Result<ProtectedHeader, JadesError> {
    let invalid = || JadesError::new(JadesErrorReason::InvalidProtectedHeader);
    let bytes = u64::try_from(crate::MAX_JADES_PROTECTED_HEADER_BYTES).map_err(|_| invalid())?;
    let limits = CodecJsonLimits::default()
        .with_input_bytes(bytes)
        .with_total_string_bytes(bytes)
        .with_string_bytes(bytes)
        .with_nodes(16_384)
        .with_container_entries(16_384)
        .with_nesting_depth(32)
        .with_work_bytes(67_108_864);
    // Admission covers the complete header, even nested extension objects
    // that the generated certificate projection intentionally ignores.
    let decoded = decode(value, Some(&limits)).map_err(|_| invalid())?;
    let Some(Kind::ObjectValue(object)) = decoded.value.kind.as_ref() else {
        return Err(invalid());
    };
    if object.members.len() > MAX_PROTECTED_PARAMETERS {
        return Err(invalid());
    }
    for member in &object.members {
        let key = member.name.as_str();
        // ETSI TS 119 182-1 prohibits the SHA-1 thumbprint. Remote key
        // selection, critical extensions and modified payload framing also
        // require processing outside this certificate-bound profile.
        if key.len() > MAX_PROTECTED_PARAMETER_NAME_BYTES
            || matches!(
                key,
                "x5t" | "b64" | "crit" | "jku" | "x5u" | "jwk" | "zip" | "sigD"
            )
        {
            return Err(invalid());
        }
    }
    drop(decoded);
    buffa::DecodeOptions::new()
        .decode_json_from_slice(value)
        .map(ProtectedHeader)
        .map_err(|_| invalid())
}

#[cfg(test)]
#[path = "header_tests.rs"]
mod tests;
