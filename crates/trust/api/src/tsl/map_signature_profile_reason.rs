// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

pub(super) const fn map_signature_profile_reason(
    reason: identity_trust_tsl_openssl::TslSignatureProfileFailureReason,
) -> crate::TrustedListSignatureProfileErrorReason {
    use crate::TrustedListSignatureProfileErrorReason as ApiReason;
    use identity_trust_tsl_openssl::TslSignatureProfileFailureReason as NativeReason;

    match reason {
        NativeReason::InvalidRootElement => ApiReason::InvalidRootElement,
        NativeReason::MissingRootId => ApiReason::MissingRootId,
        NativeReason::MissingRootElement => ApiReason::MissingRootElement,
        NativeReason::RetrievalMethodNotAllowed => ApiReason::RetrievalMethodNotAllowed,
        NativeReason::KeyInfoReferenceNotAllowed => ApiReason::KeyInfoReferenceNotAllowed,
        NativeReason::NonSameDocumentReference => ApiReason::NonSameDocumentReference,
        NativeReason::InvalidSignatureProfile => ApiReason::InvalidSignatureProfile,
        NativeReason::DuplicateId => ApiReason::DuplicateId,
        NativeReason::UnsupportedAlgorithm => ApiReason::UnsupportedAlgorithm,
        NativeReason::SignerBindingMismatch => ApiReason::SignerBindingMismatch,
        NativeReason::RootTransformProfile => ApiReason::RootTransformProfile,
        NativeReason::InvalidSignedProperties => ApiReason::InvalidSignedProperties,
        NativeReason::InvalidSigningCertificate => ApiReason::InvalidSigningCertificate,
        NativeReason::InvalidSigningTime => ApiReason::InvalidSigningTime,
        NativeReason::InvalidDataObjectFormat => ApiReason::InvalidDataObjectFormat,
        NativeReason::SigningCertificateMismatch => ApiReason::SigningCertificateMismatch,
        NativeReason::KeyInfoCertificateCount => ApiReason::KeyInfoCertificateCount,
    }
}
