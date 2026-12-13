// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Strict, bounded EUDI Wallet Relying Party registration profiles.
//!
//! Authentication receipts in this crate prove format and signature processing
//! only. They deliberately do not assert that a registrar, WRPRC signer, or
//! WRPAC certification path is trusted.

mod digest;
mod document;
mod error;
mod json;
mod map_error_to_proto;
mod model;
#[cfg(any(feature = "native", feature = "wasm"))]
mod registry;
mod wrpac;
mod wrprc;

pub use digest::ArtifactDigest;
pub use document::{prepare_registration_document, PreparedRegistrarRegistrationDocument};
pub use error::{RegistrationError, RegistrationErrorReason};
pub use model::{
    BoundedText, ClaimPath, CredentialMetadata, CredentialRequest, DcSdJwtMetadata, IntendedUse,
    LocalizedText, MsoMdocMetadata, PolicyReference, ProtocolProfile, ProvidedAttestation,
    RegistryPagination, RegistryPayload, RegistryPayloadShape, ServiceRegistrationStatus,
    SupervisoryAuthority, WalletRelyingParty, WalletRelyingPartyService, WrpEntitlement,
};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use registry::{
    authenticate_registry_record, AuthenticatedRegistryRecord, RegistrarCertificateChain,
    RegistryAuthenticationInput, RegistryIntendedUseQuery, RegistryMetadata, ValidatedJwks,
};
pub use wrpac::{
    authenticate_access_certificate_association, AccessCertificateBinding,
    AuthenticatedAccessCertificateAssociation,
};
#[cfg(any(feature = "native", feature = "wasm"))]
pub use wrprc::{
    authenticate_presented_wrprc_cose_sign1, authenticate_presented_wrprc_jades,
    authenticate_wrprc_cose_sign1, authenticate_wrprc_jades, RegistrationCertificateCoseAlgorithm,
    RegistrationCertificateCoseAuthenticationInput,
    RegistrationCertificateJadesAuthenticationInput, RegistrationCertificateJadesPolicy,
};
pub use wrprc::{
    authenticate_registration_certificate, parse_registration_certificate,
    AuthenticatedRegistrationCertificate, AuthenticatedRepresentation,
    ParsedRegistrationCertificate, RegisteredCredentialFormat, RegistrationCertificateBinding,
    RegistrationCertificateFormat, RegistrationCertificatePolicy, RegistrationCertificateProof,
    SignedLocalizedText,
};
