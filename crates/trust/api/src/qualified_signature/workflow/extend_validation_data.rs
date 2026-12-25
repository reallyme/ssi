// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::identity::trust::signature::v1::{
    ExtendQualifiedSignatureValidationData, ExtendedQualifiedSignatureValidationData,
};
use reallyme_ssi_proto::GuardedBytes;
use thiserror::Error;
use time::OffsetDateTime;

use crate::qualified_signature::{
    validate_qualified_jades_signature, QualifiedJadesTrust, QualifiedJadesValidationError,
};
use crate::{
    verify_qualified_timestamp_renewal, AuthenticatedTrustedList, QualifiedTimestampRenewalError,
    QualifiedTimestampRenewalTrust,
};

include!("generated/extend_validation_data_models_api.rs");

include!("generated/extend_validation_data_methods_api.rs");

fn extend_validation_data_impl(
    request: ExtendQualifiedSignatureValidationData,
    signing_trust: &QualifiedJadesTrust<'_>,
    renewal_roots: &[GuardedBytes],
    renewal_list: &dyn AuthenticatedTrustedList,
) -> Result<ExtendedQualifiedSignatureValidationData, SignatureValidationExtensionError> {
    use SignatureValidationExtensionError as Error;

    let artifact = request.signature.as_option().ok_or(Error::MissingInput)?;
    let prior = artifact
        .signature_timestamp
        .as_option()
        .ok_or(Error::MissingInput)?;
    let renewal = request
        .archive_renewal
        .as_option()
        .ok_or(Error::MissingInput)?;
    let original_validation = validate_qualified_jades_signature(artifact, signing_trust)?;
    verify_qualified_timestamp_renewal(
        prior,
        renewal,
        renewal_roots,
        &QualifiedTimestampRenewalTrust {
            previous_trust_anchors: signing_trust.timestamp_trust_anchors,
            previous_trusted_list: signing_trust.timestamp_list,
            renewal_trusted_list: renewal_list,
        },
    )?;
    let receipt = renewal
        .renewal
        .as_option()
        .and_then(|archive| archive.historical_verification.as_option())
        .ok_or(Error::MissingInput)?;
    let renewed_at = OffsetDateTime::from_unix_timestamp(receipt.generated_at_unix_seconds)
        .and_then(|time| time.replace_nanosecond(receipt.generated_at_nanos))
        .map_err(|_| Error::FutureRenewal)?;
    if renewed_at > signing_trust.observed_at {
        return Err(Error::FutureRenewal);
    }
    Ok(ExtendedQualifiedSignatureValidationData::default()
        .with_original(artifact.clone())
        .with_archive_renewal(renewal.clone())
        .with_validation_result(original_validation))
}
