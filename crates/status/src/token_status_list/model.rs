// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[path = "model_json.rs"]
mod json;

/// Protected JWT `typ` value required by OAuth Token Status List draft-21.
pub const STATUS_LIST_JWT_TYPE: &str = "statuslist+jwt";
/// HTTP media type for a Token Status List JWT response.
pub const STATUS_LIST_JWT_MEDIA_TYPE: &str = "application/statuslist+jwt";
/// CWT media type required by OAuth Token Status List draft-21.
pub const STATUS_LIST_CWT_MEDIA_TYPE: &str = "application/statuslist+cwt";
/// Registered CoAP Content-Format identifier for a Token Status List CWT.
pub const STATUS_LIST_CWT_CONTENT_FORMAT: u64 = 279;

/// Maximum number of status entries accepted by this profile implementation.
pub const MAX_TOKEN_STATUS_ENTRIES: usize = 1_048_576;
/// Maximum compressed status-list byte length accepted at the boundary.
pub const MAX_COMPRESSED_STATUS_BYTES: usize = 600_000;
/// Maximum encoded COSE_Sign1 bytes accepted for a Status List CWT.
#[cfg(any(feature = "native", feature = "wasm"))]
pub const MAX_TOKEN_STATUS_CWT_BYTES: usize = 700_000;
/// Maximum URI byte length accepted for subject and aggregation identifiers.
#[cfg(any(feature = "native", feature = "wasm"))]
pub const MAX_STATUS_URI_BYTES: usize = 2_048;

/// Maximum number of certificates accepted in a Token Status List `x5c` path.
pub const MAX_TOKEN_STATUS_X5C_CERTIFICATES: usize = 8;
/// Maximum DER byte length accepted for one Token Status List certificate.
pub const MAX_TOKEN_STATUS_X5C_CERTIFICATE_BYTES: usize = 65_536;
/// Maximum aggregate DER byte length accepted for a Token Status List path.
pub const MAX_TOKEN_STATUS_X5C_CHAIN_BYTES: usize = 262_144;

/// Default maximum accepted age of a Token Status List, measured from `iat`.
pub const DEFAULT_TOKEN_STATUS_LIST_MAX_AGE_SECS: u64 = 86_400;

/// Relying-party freshness ceiling applied when verifying a Token Status List.
///
/// `exp` is optional in draft-21, so an authenticated list without `exp`
/// would otherwise be accepted indefinitely. The verifier rejects a list once
/// `now >= iat + min(max_age_secs, ttl)`, honoring a shorter issuer-provided
/// `ttl` while never exceeding the local ceiling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TokenStatusListFreshnessPolicy {
    /// Maximum accepted age in seconds since `iat`. Must be non-zero.
    pub max_age_secs: u64,
}

impl Default for TokenStatusListFreshnessPolicy {
    fn default() -> Self {
        Self {
            max_age_secs: DEFAULT_TOKEN_STATUS_LIST_MAX_AGE_SECS,
        }
    }
}

/// Wire profile selected for Token Status List processing.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum TokenStatusListProfile {
    /// `draft-ietf-oauth-status-list-21` (June 2026).
    #[default]
    IetfDraft21,
}

/// Number of bits allocated to one status value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
#[non_exhaustive]
pub enum TokenStatusBits {
    /// One bit per status value (eight entries per byte).
    One = 1,
    /// Four possible status values.
    Two = 2,
    /// Sixteen possible status values.
    Four = 4,
    /// One full byte per status value.
    Eight = 8,
}

impl TokenStatusBits {
    pub(crate) const fn width(self) -> u8 {
        self as u8
    }

    pub(crate) const fn from_width(width: u8) -> Option<Self> {
        match width {
            1 => Some(Self::One),
            2 => Some(Self::Two),
            4 => Some(Self::Four),
            8 => Some(Self::Eight),
            _ => None,
        }
    }

    pub(crate) const fn maximum_value(self) -> u8 {
        match self {
            Self::One => 1,
            Self::Two => 3,
            Self::Four => 15,
            Self::Eight => u8::MAX,
        }
    }
}

/// JSON representation of the `status_list` claim.
#[derive(Clone, Eq, PartialEq, Zeroize, ZeroizeOnDrop)]
pub struct TokenStatusListPayload {
    /// Bits allocated to each status value.
    pub bits: u8,
    /// Base64url-without-padding encoded ZLIB-compressed status bytes.
    pub lst: String,
    /// Optional URI of a Status List Aggregation document.
    pub aggregation_uri: Option<String>,
}

/// JWT claim set for an IETF Token Status List.
/// Cloning produces an independent zeroizing owner; diagnostics redact the claims.
#[derive(Clone, Eq, PartialEq, Zeroize, ZeroizeOnDrop)]
pub struct TokenStatusListClaims {
    /// Explicit local wire profile; it is not serialized as a token claim.
    #[zeroize(skip)]
    pub profile: TokenStatusListProfile,
    /// URI that uniquely identifies this status list.
    pub sub: String,
    /// NumericDate at which the list was issued.
    pub iat: u64,
    /// Optional NumericDate after which the token is invalid.
    pub exp: Option<u64>,
    /// Optional maximum cache lifetime in seconds.
    pub ttl: Option<u64>,
    /// Compressed status-list claim.
    pub status_list: TokenStatusListPayload,
}

/// Authenticated and decompressed Token Status List.
#[derive(Eq, PartialEq, Zeroize, ZeroizeOnDrop)]
pub struct VerifiedTokenStatusList {
    /// Authenticated claims.
    pub(crate) claims: TokenStatusListClaims,
    /// Packed status bytes in draft-defined least-significant-bit-first order.
    pub(crate) packed_statuses: Vec<u8>,
}

/// Typed credential status values defined by the Token Status List profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum TokenStatusValue {
    /// The referenced token is valid.
    Valid,
    /// The referenced token is invalid or revoked.
    Invalid,
    /// The referenced token is temporarily suspended.
    Suspended,
}

impl VerifiedTokenStatusList {
    /// Returns the authenticated Token Status List claims.
    #[must_use]
    pub const fn claims(&self) -> &TokenStatusListClaims {
        &self.claims
    }

    /// Returns the authenticated, decompressed packed status bytes.
    #[must_use]
    pub fn packed_statuses(&self) -> &[u8] {
        &self.packed_statuses
    }
}

/// Stable invalid-input reasons for the Token Status List profile.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum TokenStatusListInvalidReason {
    /// The caller selected a profile this implementation does not support.
    #[error("unsupported token status list profile")]
    UnsupportedProfile,
    /// A required URI is absent, oversized, or not an absolute URI.
    #[error("invalid token status list URI")]
    InvalidUri,
    /// The selected bit width is not one of 1, 2, 4, or 8.
    #[error("invalid token status bit width")]
    InvalidBits,
    /// A status value cannot be represented by the selected bit width.
    #[error("token status value exceeds bit width")]
    StatusValueOutOfRange,

    /// An authenticated value is not one of the supported profile statuses.
    #[error("unsupported token status value")]
    UnsupportedStatusValue,
    /// The status list is empty or exceeds the local resource limit.
    #[error("invalid token status list length")]
    InvalidLength,
    /// The requested status index does not address a packed status value.
    #[error("invalid token status list index")]
    InvalidIndex,
    /// Expiration precedes issuance, TTL is zero, or the freshness window
    /// cannot be represented.
    #[error("invalid token status time claims")]
    InvalidTimeClaims,
    /// Compressed status bytes are malformed or exceed the resource limit.
    #[error("invalid compressed token status list")]
    InvalidCompressedList,
    /// Authenticated CWT claims do not match the required profile shape.
    #[error("invalid token status list CWT claims")]
    InvalidCwtClaims,
    /// A requested identifier is empty or exceeds its bound.
    #[error("invalid revocation identifier")]
    InvalidIdentifier,
}

/// Token Status List profile error.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum TokenStatusListError {
    /// Component-owned failure with an explicit SSI interpretation.
    #[error("upstream component failure")]
    Upstream(reallyme_ssi_proto::upstream_failure::UpstreamFailure),

    /// Claims or status values violate the profile.
    #[error("invalid token status list input")]
    InvalidInput(TokenStatusListInvalidReason),
    /// JSON or CBOR serialization failed.
    #[error("token status list encoding failed")]
    Encoding,
    /// Authentication failed or the JOSE envelope was invalid.
    #[error("token status list authentication failed")]
    Authentication,
    /// The authenticated token is expired at the supplied verification time.
    #[error("token status list expired")]
    Expired,
    /// A certificate-backed list has exceeded its authenticated TTL or local age ceiling.
    #[error("certificate status list stale")]
    Stale,
    /// The transport owner could not retrieve the requested list.
    #[error("certificate status list retrieval unavailable")]
    RetrievalUnavailable,
    /// The authenticated token was issued after the supplied verification time.
    #[error("token status list not yet valid")]
    NotYetValid,
    /// The authenticated subject does not equal the expected publication URI.
    #[error("token status list subject mismatch")]
    SubjectMismatch,
    /// The protected `x5c` header is absent, malformed, or exceeds a bound.
    #[error("invalid token status list certificate chain")]
    InvalidCertificateChain,
    /// The caller-supplied path resolver did not authenticate the certificate path.
    #[error("token status list certificate path rejected")]
    CertificatePathRejected,
    /// The authenticated leaf certificate did not contain a valid P-256 key.
    #[error("invalid token status list certificate key")]
    InvalidCertificateKey,
}

impl reallyme_ssi_proto::upstream_failure::StackErrorSource for TokenStatusListError {
    fn upstream_failure(&self) -> Option<reallyme_ssi_proto::upstream_failure::UpstreamFailure> {
        match self {
            Self::Upstream(failure) => Some(*failure),
            Self::InvalidInput(..)
            | Self::Encoding
            | Self::Authentication
            | Self::Expired
            | Self::Stale
            | Self::RetrievalUnavailable
            | Self::NotYetValid
            | Self::SubjectMismatch
            | Self::InvalidCertificateChain
            | Self::CertificatePathRejected
            | Self::InvalidCertificateKey => None,
        }
    }
}

impl TokenStatusListError {
    /// Reinterprets a local operation without discarding component provenance.
    pub fn from_component(
        source: impl reallyme_ssi_proto::upstream_failure::StackErrorSource,
        context: Self,
    ) -> Self {
        match source.upstream_failure() {
            Some(failure) => Self::Upstream(failure.with_context(reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(context))),
            None => context,
        }
    }
}

impl From<TokenStatusListError>
    for reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError
{
    fn from(error: TokenStatusListError) -> Self {
        if let Some(failure) =
            reallyme_ssi_proto::upstream_failure::StackErrorSource::upstream_failure(&error)
        {
            return failure.into();
        }
        reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(error).into()
    }
}

// Keep the semantic enum independent of the schema's legacy wire spelling.
impl serde::Serialize for TokenStatusBits {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let value = match self {
            Self::One => reallyme_ssi_proto::generated::legacy_token_status::TokenStatusBits::TOKEN_STATUS_BITS_ONE,
            Self::Two => reallyme_ssi_proto::generated::legacy_token_status::TokenStatusBits::TOKEN_STATUS_BITS_TWO,
            Self::Four => reallyme_ssi_proto::generated::legacy_token_status::TokenStatusBits::TOKEN_STATUS_BITS_FOUR,
            Self::Eight => reallyme_ssi_proto::generated::legacy_token_status::TokenStatusBits::TOKEN_STATUS_BITS_EIGHT,
        };
        value.serialize_legacy(serializer)
    }
}

#[derive(Debug, thiserror::Error)]
#[error("unsupported legacy value")]
enum TokenStatusBitsJsonErrorReason {
    Unsupported,
}

impl<'de> serde::Deserialize<'de> for TokenStatusBits {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = reallyme_ssi_proto::generated::legacy_token_status::TokenStatusBits::deserialize_legacy(deserializer)?;
        match value {
            reallyme_ssi_proto::generated::legacy_token_status::TokenStatusBits::TOKEN_STATUS_BITS_ONE => Ok(Self::One),
            reallyme_ssi_proto::generated::legacy_token_status::TokenStatusBits::TOKEN_STATUS_BITS_TWO => Ok(Self::Two),
            reallyme_ssi_proto::generated::legacy_token_status::TokenStatusBits::TOKEN_STATUS_BITS_FOUR => Ok(Self::Four),
            reallyme_ssi_proto::generated::legacy_token_status::TokenStatusBits::TOKEN_STATUS_BITS_EIGHT => Ok(Self::Eight),
            _ => Err(serde::de::Error::custom(TokenStatusBitsJsonErrorReason::Unsupported)),
        }
    }
}

// Serde structs accept positional arrays. These protocol boundaries require
// an object and leave complete syntax validation to the JSON decoder.
pub(super) fn starts_with_json_object(input: &[u8]) -> bool {
    input.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{')
}
