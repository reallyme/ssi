// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::generated::proto::identity::audit::v1 as audit_pb;
use crate::generated::proto::identity::credential::v1 as pb;
use zeroize::Zeroize;

/// Recursively clears identifying credential and audit material in place.
pub fn zeroize_credential_envelope(envelope: &mut pb::CredentialEnvelope) {
    envelope.zeroize();
}

/// Clear a generated credential status reference in place.
pub fn zeroize_credential_status(status: &mut pb::CredentialStatus) {
    status.zeroize();
}

/// Recursively clear holder-private claim openings and copied signature material.
pub fn zeroize_subject_private_bundle(bundle: &mut pb::SubjectPrivateBundle) {
    bundle.zeroize();
}

/// Recursively clear a generated public-key reference.
pub fn zeroize_public_key_ref(key: &mut pb::PublicKeyRef) {
    key.zeroize();
}

/// Clear a generated issuer identifier.
pub fn zeroize_issuer_identifier(identifier: &mut pb::IssuerIdentifier) {
    identifier.zeroize();
}

/// Clear a generated credential subject identifier.
pub fn zeroize_credential_subject_identifier(identifier: &mut pb::CredentialSubjectIdentifier) {
    identifier.zeroize();
}

/// Recursively clear a generated holder binding.
pub fn zeroize_holder_binding(binding: &mut pb::HolderBinding) {
    binding.zeroize();
}

/// Recursively clear generated QEAA audit evidence in place.
pub fn zeroize_qeaa_compliance(qeaa: &mut audit_pb::QeaaCompliance) {
    qeaa.zeroize();
}

#[cfg(test)]
#[path = "zeroize_credential_tests.rs"]
mod tests;
