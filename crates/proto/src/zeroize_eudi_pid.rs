// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::generated::proto::identity::eudi::v1 as pb;
use zeroize::Zeroize;

include!("generated/zeroize_eudi_pid_operations_api.rs");

fn zeroize_eudi_natural_person_pid_impl(value: &mut pb::EudiNaturalPersonPidFacts) {
    value.zeroize();
}

fn zeroize_eudi_legal_person_pid_impl(value: &mut pb::EudiLegalPersonPidFacts) {
    value.zeroize();
}

fn zeroize_eudi_pid_issuance_authorization_impl(value: &mut pb::EudiPidIssuanceAuthorizationFacts) {
    value.zeroize();
}

fn zeroize_eudi_pid_allocation_impl(value: &mut pb::EudiPidAllocationFacts) {
    value.zeroize();
}

fn zeroize_eudi_pid_revocation_impl(value: &mut pb::EudiPidRevocationFacts) {
    value.zeroize();
}

fn zeroize_eudi_catalogue_document_impl(value: &mut pb::EudiCatalogueDocument) {
    value.zeroize();
}

#[cfg(test)]
#[path = "zeroize_eudi_pid_tests.rs"]
mod tests;
