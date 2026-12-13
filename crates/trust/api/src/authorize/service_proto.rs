// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa_types::sensitive::Timestamp;
use identity_trust_tsl_core::{MAX_TSL_PROVIDERS, MAX_TSL_SERVICES};
use reallyme_ssi_proto::generated::proto::identity::trust::v1 as trust_pb;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use thiserror::Error;

use super::{TrustedListServiceAuthorization, TrustedListServiceId};

const SHA256_BYTES: usize = 32;
// Protobuf Timestamp bounds the calendar to years 0001 through 9999.
const MIN_TIMESTAMP_SECONDS: i64 = -62_135_596_800;
const MAX_TIMESTAMP_SECONDS: i64 = 253_402_300_799;
const NANOS_PER_SECOND: u32 = 1_000_000_000;

/// Conversion failures for the trusted-list service protobuf contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum TrustedListServiceProtoError {
    /// The signed document fingerprint is absent or has the wrong length.
    #[error("invalid trusted-list document SHA-256")]
    InvalidDocumentSha256,
    /// The provider ordinal was omitted.
    #[error("missing trusted-list provider index")]
    MissingProviderIndex,
    /// The service ordinal was omitted.
    #[error("missing trusted-list service index")]
    MissingServiceIndex,
    /// The provider ordinal exceeds the trusted-list parser's bounds.
    #[error("trusted-list provider index out of range")]
    ProviderIndexOutOfRange,
    /// The service ordinal exceeds the trusted-list parser's bounds.
    #[error("trusted-list service index out of range")]
    ServiceIndexOutOfRange,
    /// The authorization time or signed state time does not fit Protobuf Timestamp.
    #[error("trusted-list timestamp out of range")]
    TimestampOutOfRange,
    /// The authorized state is missing a signed service type or status URI.
    #[error("missing signed trusted-list service identifier")]
    InvalidSignedServiceState,
}

impl From<TrustedListServiceProtoError> for IdentityCoreErrorReason {
    fn from(error: TrustedListServiceProtoError) -> Self {
        use TrustedListServiceProtoError as Error;
        match error {
            Error::InvalidDocumentSha256 => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SERVICE_INVALID_DOCUMENT_SHA256
            }
            Error::MissingProviderIndex => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SERVICE_MISSING_PROVIDER_INDEX
            }
            Error::MissingServiceIndex => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SERVICE_MISSING_SERVICE_INDEX
            }
            Error::ProviderIndexOutOfRange => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SERVICE_PROVIDER_INDEX_OUT_OF_RANGE
            }
            Error::ServiceIndexOutOfRange => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SERVICE_SERVICE_INDEX_OUT_OF_RANGE
            }
            Error::TimestampOutOfRange => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SERVICE_TIMESTAMP_OUT_OF_RANGE
            }
            Error::InvalidSignedServiceState => {
                Self::IDENTITY_CORE_ERROR_REASON_TSL_SERVICE_INVALID_SIGNED_STATE
            }
        }
    }
}

impl TryFrom<&trust_pb::TrustedListServiceReference> for TrustedListServiceId {
    type Error = TrustedListServiceProtoError;

    fn try_from(value: &trust_pb::TrustedListServiceReference) -> Result<Self, Self::Error> {
        parse_reference(
            value.document_sha256.as_slice(),
            value.provider_index,
            value.service_index,
        )
    }
}

impl TryFrom<&trust_pb::TrustedListServiceReferenceView<'_>> for TrustedListServiceId {
    type Error = TrustedListServiceProtoError;

    fn try_from(
        value: &trust_pb::TrustedListServiceReferenceView<'_>,
    ) -> Result<Self, Self::Error> {
        parse_reference(
            value.document_sha256,
            value.provider_index,
            value.service_index,
        )
    }
}

impl TryFrom<TrustedListServiceId> for trust_pb::TrustedListServiceReference {
    type Error = TrustedListServiceProtoError;

    fn try_from(value: TrustedListServiceId) -> Result<Self, Self::Error> {
        validate_indices(value.provider_index(), value.service_index())?;
        let provider_index = u64::try_from(value.provider_index())
            .map_err(|_| TrustedListServiceProtoError::ProviderIndexOutOfRange)?;
        let service_index = u64::try_from(value.service_index())
            .map_err(|_| TrustedListServiceProtoError::ServiceIndexOutOfRange)?;
        Ok(Self::default()
            .with_document_sha256(value.document_sha256().to_vec())
            .with_provider_index(provider_index)
            .with_service_index(service_index))
    }
}

impl TryFrom<&TrustedListServiceAuthorization<'_>> for trust_pb::TrustedListServiceAuthorization {
    type Error = TrustedListServiceProtoError;

    fn try_from(value: &TrustedListServiceAuthorization<'_>) -> Result<Self, Self::Error> {
        let evaluated_at = value.evaluated_at();
        let effective_from = value.effective_from();
        let effective_until = value
            .effective_until()
            .map(|time| timestamp(time.unix_seconds(), time.nanosecond()))
            .transpose()?;
        let service_type_uri = value
            .service_type()
            .as_uri()
            .ok_or(TrustedListServiceProtoError::InvalidSignedServiceState)?;
        let service_status_uri = value
            .status()
            .as_uri()
            .ok_or(TrustedListServiceProtoError::InvalidSignedServiceState)?;
        let authorization = Self::default()
            .with_service(trust_pb::TrustedListServiceReference::try_from(
                value.service(),
            )?)
            .with_matched_spki_sha256(value.matched_spki_sha256().to_vec())
            .with_purpose(trust_pb::AuthorizationPurpose::from(value.purpose()))
            .with_evaluated_at(timestamp(
                evaluated_at.unix_timestamp(),
                evaluated_at.nanosecond(),
            )?)
            .with_service_type_uri(service_type_uri.to_owned())
            .with_service_status_uri(service_status_uri.to_owned())
            .with_effective_from(timestamp(
                effective_from.unix_seconds(),
                effective_from.nanosecond(),
            )?);
        Ok(match effective_until {
            Some(effective_until) => authorization.with_effective_until(effective_until),
            None => authorization,
        })
    }
}

fn parse_reference(
    document_sha256: &[u8],
    provider_index: Option<u64>,
    service_index: Option<u64>,
) -> Result<TrustedListServiceId, TrustedListServiceProtoError> {
    let digest = <[u8; SHA256_BYTES]>::try_from(document_sha256)
        .map_err(|_| TrustedListServiceProtoError::InvalidDocumentSha256)?;
    let provider_index =
        provider_index.ok_or(TrustedListServiceProtoError::MissingProviderIndex)?;
    let service_index = service_index.ok_or(TrustedListServiceProtoError::MissingServiceIndex)?;
    let provider_index = usize::try_from(provider_index)
        .map_err(|_| TrustedListServiceProtoError::ProviderIndexOutOfRange)?;
    let service_index = usize::try_from(service_index)
        .map_err(|_| TrustedListServiceProtoError::ServiceIndexOutOfRange)?;
    validate_indices(provider_index, service_index)?;
    Ok(TrustedListServiceId::new(
        digest,
        provider_index,
        service_index,
    ))
}

fn validate_indices(
    provider_index: usize,
    service_index: usize,
) -> Result<(), TrustedListServiceProtoError> {
    if provider_index >= MAX_TSL_PROVIDERS {
        return Err(TrustedListServiceProtoError::ProviderIndexOutOfRange);
    }
    if service_index >= MAX_TSL_SERVICES {
        return Err(TrustedListServiceProtoError::ServiceIndexOutOfRange);
    }
    Ok(())
}

fn timestamp(seconds: i64, nanos: u32) -> Result<Timestamp, TrustedListServiceProtoError> {
    if !(MIN_TIMESTAMP_SECONDS..=MAX_TIMESTAMP_SECONDS).contains(&seconds)
        || nanos >= NANOS_PER_SECOND
    {
        return Err(TrustedListServiceProtoError::TimestampOutOfRange);
    }
    let nanos =
        i32::try_from(nanos).map_err(|_| TrustedListServiceProtoError::TimestampOutOfRange)?;
    Ok(Timestamp { seconds, nanos })
}
