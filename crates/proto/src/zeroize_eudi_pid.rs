// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::generated::proto::identity::eudi::v1 as pb;
use zeroize::Zeroize;

/// Clears a natural-person PID graph, including biometric and contact data.
pub fn zeroize_eudi_natural_person_pid(value: &mut pb::EudiNaturalPersonPidFacts) {
    value.zeroize();
}

/// Clears a legal-person PID graph and its registration identifiers.
pub fn zeroize_eudi_legal_person_pid(value: &mut pb::EudiLegalPersonPidFacts) {
    value.zeroize();
}

/// Clears PID issuance-authorization identifiers and decision facts.
pub fn zeroize_eudi_pid_issuance_authorization(value: &mut pb::EudiPidIssuanceAuthorizationFacts) {
    value.zeroize();
}

/// Clears PID allocation candidates and existing subject identifiers.
pub fn zeroize_eudi_pid_allocation(value: &mut pb::EudiPidAllocationFacts) {
    value.zeroize();
}

/// Clears PID revocation actors, issuer identity, and timestamps.
pub fn zeroize_eudi_pid_revocation(value: &mut pb::EudiPidRevocationFacts) {
    value.zeroize();
}

/// Clears a canonical EUDI catalogue JSON document.
pub fn zeroize_eudi_catalogue_document(value: &mut pb::EudiCatalogueDocument) {
    value.zeroize();
}

#[cfg(test)]
#[path = "zeroize_eudi_pid_tests.rs"]
mod tests;
