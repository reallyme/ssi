// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use url::Url;

use crate::{ConformanceError, Result};

const MAX_STATUS_URI_BYTES: usize = 2_048;
const MAX_STATUS_IDENTIFIER_BYTES: usize = 64;
const IDENTIFIER_LIST_CONTENT_TYPE: &str = "application/identifierlist+cwt";
const STATUS_LIST_CONTENT_TYPE: &str = "application/statuslist+cwt";

include!("generated/eu_status_models_api.rs");

include!("generated/eu_status_operations_api.rs");

fn validate_eu_mdoc_status_impl(
    facts: &EuMdocStatusTokenFacts<'_>,
    prior_references: &[MdocStatusCorrelationKey<'_>],
) -> Result<()> {
    validate_reference(&facts.reference)?;
    if prior_references
        .iter()
        .any(|prior| references_equal(prior, &facts.reference))
    {
        return Err(ConformanceError::CorrelatableMdocStatusReference);
    }
    if facts.expires_at <= facts.verified_at
        || facts.issued_at > facts.verified_at
        || facts.time_to_live == Some(0)
        || status_token_stale(facts)
        || !facts.protected_x5chain_present
        || !facts.signature_and_certificate_binding_valid
        || !facts.binary_revocation_only
        || !facts.irreversible_revocation
    {
        return Err(ConformanceError::InvalidEuMdocStatusProfile);
    }

    match facts.reference {
        MdocStatusCorrelationKey::StatusList { .. } => {
            if facts.content_type != STATUS_LIST_CONTENT_TYPE
                || facts.bits_per_status != Some(1)
                || !facts.status_list_claim_present
                || facts.identifier_list_claim_65530_present
            {
                return Err(ConformanceError::InvalidEuMdocStatusProfile);
            }
        }
        MdocStatusCorrelationKey::IdentifierList { .. } => {
            if facts.content_type != IDENTIFIER_LIST_CONTENT_TYPE
                || facts.bits_per_status.is_some()
                || facts.status_list_claim_present
                || !facts.identifier_list_claim_65530_present
            {
                return Err(ConformanceError::InvalidEuMdocStatusProfile);
            }
        }
    }
    Ok(())
}

fn validate_eu_mdoc_status_capabilities_impl(facts: EuMdocStatusCapabilities) -> Result<()> {
    if facts.wallet_implements_both_mechanisms
        && facts.issuer_verifies_both_for_wallet_attestations
        && facts.wallet_attestations_use_profiled_revocation
        && facts.relying_party_status_check_supports_both
    {
        Ok(())
    } else {
        Err(ConformanceError::InvalidEuMdocStatusProfile)
    }
}

fn validate_reference(reference: &MdocStatusCorrelationKey<'_>) -> Result<()> {
    let (uri, identifier_valid) = match reference {
        MdocStatusCorrelationKey::StatusList { uri, .. } => (*uri, true),
        MdocStatusCorrelationKey::IdentifierList { uri, identifier } => (
            *uri,
            !identifier.is_empty() && identifier.len() <= MAX_STATUS_IDENTIFIER_BYTES,
        ),
    };
    let parsed = Url::parse(uri).map_err(|_| ConformanceError::InvalidEuMdocStatusProfile)?;
    if uri.is_empty()
        || uri.len() > MAX_STATUS_URI_BYTES
        || uri.trim() != uri
        || !matches!(parsed.scheme(), "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
        || !identifier_valid
    {
        return Err(ConformanceError::InvalidEuMdocStatusProfile);
    }
    Ok(())
}

/// Returns whether the token's `ttl` window closed at or before verification.
///
/// An `iat + ttl` sum beyond `u64::MAX` lies past any representable
/// verification time, so it never marks the token stale.
fn status_token_stale(facts: &EuMdocStatusTokenFacts<'_>) -> bool {
    facts.time_to_live.is_some_and(|ttl| {
        facts
            .issued_at
            .checked_add(ttl)
            .is_some_and(|fresh_until| fresh_until <= facts.verified_at)
    })
}

/// Compare status-list URIs by their normalized WHATWG URL serialization.
///
/// A URI that does not parse is compared byte-for-byte, which keeps the
/// uniqueness check conservative for malformed prior allocations.
fn uris_equal(left: &str, right: &str) -> bool {
    match (Url::parse(left), Url::parse(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => left == right,
    }
}

fn references_equal(
    left: &MdocStatusCorrelationKey<'_>,
    right: &MdocStatusCorrelationKey<'_>,
) -> bool {
    match (left, right) {
        (
            MdocStatusCorrelationKey::StatusList {
                uri: left_uri,
                index: left_index,
            },
            MdocStatusCorrelationKey::StatusList {
                uri: right_uri,
                index: right_index,
            },
        ) => left_index == right_index && uris_equal(left_uri, right_uri),
        (
            MdocStatusCorrelationKey::IdentifierList {
                uri: left_uri,
                identifier: left_identifier,
            },
            MdocStatusCorrelationKey::IdentifierList {
                uri: right_uri,
                identifier: right_identifier,
            },
        ) => left_identifier == right_identifier && uris_equal(left_uri, right_uri),
        _ => false,
    }
}
