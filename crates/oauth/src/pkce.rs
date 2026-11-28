// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! RFC 7636 PKCE support. This crate permits S256 only.

use core::fmt;

use reallyme_codec::base64url::{base64url_to_bytes, bytes_to_base64url};
use reallyme_crypto::sha2::digest as digest_sha2_256;
use secrecy::{ExposeSecret, SecretString};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{OauthError, OauthResult, Reason};
use crate::validation::validate_token;

/// PKCE code challenge method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CodeChallengeMethod {
    /// S256 code challenge method.
    S256,
}

/// Secret-bearing PKCE verifier.
#[derive(ZeroizeOnDrop)]
pub struct PkceVerifier {
    verifier: SecretString,
}

impl PkceVerifier {
    /// Creates a verifier after RFC 7636 length and character validation.
    pub fn new(verifier: SecretString) -> OauthResult<Self> {
        validate_code_verifier(verifier.expose_secret())?;
        Ok(Self { verifier })
    }

    /// Computes the S256 code challenge.
    #[must_use]
    pub fn challenge(&self) -> PkceChallenge {
        let digest = digest_sha2_256(self.verifier.expose_secret().as_bytes());
        PkceChallenge {
            code_challenge: bytes_to_base64url(digest.as_bytes()),
            code_challenge_method: CodeChallengeMethod::S256,
        }
    }

    /// Exposes the verifier for token request construction.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        self.verifier.expose_secret()
    }
}

/// Public PKCE challenge parameters for authorization or PAR requests.
#[derive(PartialEq, Eq)]
pub struct PkceChallenge {
    /// S256 challenge.
    pub code_challenge: String,
    /// Challenge method. Only S256 is supported.
    pub code_challenge_method: CodeChallengeMethod,
}

impl fmt::Debug for PkceChallenge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PkceChallenge([REDACTED])")
    }
}

impl Zeroize for PkceChallenge {
    fn zeroize(&mut self) {
        self.code_challenge.zeroize();
    }
}

impl Drop for PkceChallenge {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PkceChallenge {}

/// Length of an unpadded base64url SHA-256 S256 code challenge (RFC 7636 §4.2).
const S256_CODE_CHALLENGE_BYTES: usize = 43;

/// Decoded length of an S256 code challenge (one SHA-256 digest).
const S256_DIGEST_BYTES: usize = 32;

impl PkceChallenge {
    /// Validates the public challenge.
    ///
    /// Only S256 is supported, so the challenge must be exactly the canonical
    /// 43-byte unpadded base64url encoding of a 32-byte SHA-256 digest.
    pub fn validate(&self) -> OauthResult<()> {
        validate_token(&self.code_challenge)?;
        if self.code_challenge.len() != S256_CODE_CHALLENGE_BYTES
            || !self
                .code_challenge
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(OauthError::new(Reason::InvalidPkce));
        }
        let digest = Zeroizing::new(
            base64url_to_bytes(&self.code_challenge)
                .map_err(|_| OauthError::new(Reason::InvalidPkce))?,
        );
        if digest.len() != S256_DIGEST_BYTES
            || Zeroizing::new(bytes_to_base64url(&digest)).as_str() != self.code_challenge
        {
            return Err(OauthError::new(Reason::InvalidPkce));
        }
        Ok(())
    }
}

fn validate_code_verifier(value: &str) -> OauthResult<()> {
    validate_token(value)?;
    let len = value.len();
    if !(43..=128).contains(&len) {
        return Err(OauthError::new(Reason::InvalidPkce));
    }
    for byte in value.as_bytes() {
        let valid = matches!(
            *byte,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~'
        );
        if !valid {
            return Err(OauthError::new(Reason::InvalidPkce));
        }
    }
    Ok(())
}

// Keep the semantic enum independent of the schema's legacy wire spelling.
impl serde::Serialize for CodeChallengeMethod {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let value = match self {
            Self::S256 => reallyme_ssi_proto::generated::legacy_oauth::CodeChallengeMethod::CODE_CHALLENGE_METHOD_S256,
        };
        value.serialize_legacy(serializer)
    }
}

#[derive(Debug, thiserror::Error)]
#[error("unsupported legacy value")]
enum CodeChallengeMethodJsonErrorReason {
    Unsupported,
}

impl<'de> serde::Deserialize<'de> for CodeChallengeMethod {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value =
            reallyme_ssi_proto::generated::legacy_oauth::CodeChallengeMethod::deserialize_legacy(
                deserializer,
            )?;
        match value {
            reallyme_ssi_proto::generated::legacy_oauth::CodeChallengeMethod::CODE_CHALLENGE_METHOD_S256 => Ok(Self::S256),
            _ => Err(serde::de::Error::custom(CodeChallengeMethodJsonErrorReason::Unsupported)),
        }
    }
}
