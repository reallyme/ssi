// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_credential_claims::{
    decode_commitment_value, ClaimValue, ClaimsError, ClaimsInvalidReason, SubjectPrivateBundle,
    CLAIM_COMMITMENT_VALUE_ENCODING,
};
use reallyme_ssi_proto::generated::proto::identity::credential::disclosure::v1::{
    claim_value::Kind, AuthenticatedClaim, AuthenticatedClaimMap, ClaimValue as ClaimValueProto,
    ClaimValueArray, ClaimValueMember, ClaimValueObject,
};

use crate::{
    validate_credential_envelope_command, CredentialCheckCode, CredentialCheckName,
    CredentialCheckOutcome, CredentialDecision, CredentialEnvelope, CredentialError,
    CredentialIssuerVerifier, CredentialValidationPolicy, CredentialValidationResult,
    CredentialVerificationContext,
};

const MAX_PROJECTION_INPUT_BYTES: usize = 1_048_576;
const PROJECTION_LIMIT: CredentialError = CredentialError::Claims(ClaimsError::InvalidInput(
    ClaimsInvalidReason::ClaimValueLimitExceeded,
));

/// Opt in to the typed claim projection of an accepted committed credential.
///
/// The aggregate command authenticates the issuer and every supplied opening and
/// applies all mandatory checks before any claim is decoded for release. A
/// missing bundle, unsuccessful decision, or the historical shared encoding
/// label yields only the validation report. This command is for consumers
/// authorized to receive the holder-private bundle's claim values.
pub fn validate_credential_envelope_with_claims_command(
    envelope: CredentialEnvelope,
    subject_bundle: Option<&SubjectPrivateBundle>,
    issuer_verifier: Option<&dyn CredentialIssuerVerifier>,
    verification_context: CredentialVerificationContext,
    policy: CredentialValidationPolicy,
    selected_checks: Vec<CredentialCheckName>,
) -> Result<(CredentialValidationResult, Option<AuthenticatedClaimMap>), CredentialError> {
    let encoding = envelope.claims_commitment.value_encoding.clone();
    let report = validate_credential_envelope_command(
        envelope,
        subject_bundle,
        issuer_verifier,
        verification_context,
        policy,
        selected_checks,
    );
    let Some(bundle) = subject_bundle
        .filter(|_| release_allowed(&report) && encoding != CLAIM_COMMITMENT_VALUE_ENCODING)
    else {
        return Ok((report, None));
    };

    let mut remaining = MAX_PROJECTION_INPUT_BYTES;
    let mut claims = Vec::new();
    claims
        .try_reserve_exact(bundle.claims.len())
        .map_err(|_| PROJECTION_LIMIT)?;
    for opening in &bundle.claims {
        remaining = remaining
            .checked_sub(opening.claim_path.len())
            .and_then(|budget| budget.checked_sub(opening.value.len()))
            .ok_or(PROJECTION_LIMIT)?;
        let value =
            decode_commitment_value(&encoding, &opening.value).map_err(CredentialError::Claims)?;
        let Some(value) = value else {
            return Ok((report, None));
        };
        claims.push(
            AuthenticatedClaim::default()
                .with_claim_path(opening.claim_path.as_str())
                .with_value(project_claim_value(&value)?),
        );
    }
    Ok((
        report,
        Some(AuthenticatedClaimMap::default().with_claims(claims)),
    ))
}

fn release_allowed(report: &CredentialValidationResult) -> bool {
    // The aggregate decision can evolve independently from the requirements
    // for releasing private values. Require the two actual evidence checks.
    report.valid
        && report.decision == CredentialDecision::Allow
        && [
            CredentialCheckName::Signature,
            CredentialCheckName::HolderBinding,
        ]
        .iter()
        .all(|name| {
            report.checks.iter().any(|check| {
                check.name == *name
                    && check.outcome == CredentialCheckOutcome::Pass
                    && check.code == CredentialCheckCode::Ok
            })
        })
}

fn project_claim_value(value: &ClaimValue) -> Result<ClaimValueProto, CredentialError> {
    let kind = match value {
        ClaimValue::Null => Kind::NullValue(Box::default()),
        ClaimValue::Boolean(value) => Kind::BooleanValue(*value),
        ClaimValue::String(value) => Kind::StringValue(value.as_str().into()),
        ClaimValue::Signed(value) => Kind::SignedValue(*value),
        ClaimValue::Unsigned(value) => Kind::UnsignedValue(*value),
        ClaimValue::Decimal(value) => Kind::DecimalValue(value.as_str().into()),
        ClaimValue::Bytes(value) => Kind::BytesValue(value.clone().into()),
        ClaimValue::Date(value) => Kind::DateValue(value.as_str().into()),
        ClaimValue::DateTime(value) => Kind::DateTimeValue(value.as_str().into()),
        ClaimValue::Array(values) => {
            let values = values
                .iter()
                .map(project_claim_value)
                .collect::<Result<Vec<_>, _>>()?;
            Kind::ArrayValue(Box::new(ClaimValueArray::default().with_values(values)))
        }
        ClaimValue::Object(values) => {
            let members = values
                .iter()
                .map(|(name, value)| {
                    Ok(ClaimValueMember::default()
                        .with_name(name.as_str())
                        .with_value(project_claim_value(value)?))
                })
                .collect::<Result<Vec<_>, CredentialError>>()?;
            Kind::ObjectValue(Box::new(ClaimValueObject::default().with_members(members)))
        }
        _ => {
            return Err(CredentialError::Claims(ClaimsError::InvalidInput(
                ClaimsInvalidReason::ClaimValueTypeMismatch,
            )))
        }
    };
    Ok(ClaimValueProto::default().with_kind(kind))
}

#[cfg(test)]
#[path = "project_verified_claims_tests.rs"]
mod tests;
