// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::generated::proto::identity::audit::v1 as audit_pb;
use crate::generated::proto::identity::credential::v1 as pb;
use zeroize::Zeroize;

include!("generated/zeroize_credential_operations_api.rs");

fn zeroize_credential_envelope_impl(envelope: &mut pb::CredentialEnvelope) {
    envelope.zeroize();
}

fn zeroize_credential_status_impl(status: &mut pb::CredentialStatus) {
    status.zeroize();
}

fn zeroize_subject_private_bundle_impl(bundle: &mut pb::SubjectPrivateBundle) {
    bundle.zeroize();
}

fn zeroize_public_key_ref_impl(key: &mut pb::PublicKeyRef) {
    key.zeroize();
}

fn zeroize_issuer_identifier_impl(identifier: &mut pb::IssuerIdentifier) {
    identifier.zeroize();
}

fn zeroize_credential_subject_identifier_impl(identifier: &mut pb::CredentialSubjectIdentifier) {
    identifier.zeroize();
}

fn zeroize_holder_binding_impl(binding: &mut pb::HolderBinding) {
    binding.zeroize();
}

fn zeroize_qeaa_compliance_impl(qeaa: &mut audit_pb::QeaaCompliance) {
    qeaa.zeroize();
}

#[cfg(test)]
#[path = "zeroize_credential_tests.rs"]
mod tests;
