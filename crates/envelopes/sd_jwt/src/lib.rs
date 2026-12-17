// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! SD-JWT envelope formats.
//!
//! This crate implements RFC 9901 SD-JWT issuance and verifier-side helpers:
//! compact serialization, JWS JSON Serialization, disclosure encoding,
//! recursive disclosure processing, issuer signature verification, and optional
//! key-binding JWT validation.

mod authenticated_disclosures;
mod compact;
mod credential_types;
pub use credential_types::{
    validate_sd_jwt_vc_type_claims, validate_sd_jwt_vc_types, SdJwtVcTypeClaims,
    MAX_SD_JWT_VC_ALIASES,
};
mod disclose;
mod error;
mod frame_compact_jwt;
mod hash_algorithm;
mod holder_binding;
mod json_serialization;
mod present;
mod read_credential_selectors;
mod registered_claims;
mod select_disclosures;
mod sensitive;
mod signing_jwk;
mod validate_temporal_claims;
mod verify;
mod verify_receipt;
mod verify_receipt_policy;

pub use authenticated_disclosures::{AuthenticatedSdJwtDisclosure, SdJwtDisclosurePathComponent};
pub use compact::{
    parse_sd_jwt_compact, parse_sd_jwt_or_kb_compact, serialize_sd_jwt_compact,
    serialize_sd_jwt_kb_compact, SdJwtCompact, SdJwtOrKbCompact, SdJwtWithKbCompact,
    MAX_SD_JWT_COMPACT_BYTES, MAX_SD_JWT_DISCLOSURES, MAX_SD_JWT_DISCLOSURE_BYTES,
};
pub use disclose::{
    create_array_element_disclosure, create_object_property_disclosure, decode_disclosure,
    digest_disclosure, Disclosure, DisclosureKind,
};
pub use error::SdJwtEnvelopeError;
pub use hash_algorithm::SdJwtHashAlgorithm;
pub use holder_binding::{
    build_key_binding_jwt, build_key_binding_jwt_with_signer, KeyBindingJwtBuildOptions,
    KeyBindingJwtSignerOptions, KeyBindingVerificationOptions, MAX_KB_JWT_AGE_SECONDS,
    MAX_KB_JWT_FUTURE_IAT_SKEW_SECONDS,
};
pub use json_serialization::{
    parse_sd_jwt_json_serialization, SdJwtJsonSerialization, SdJwtJsonSerializationSet,
    MAX_SD_JWT_JSON_BYTES, MAX_SD_JWT_JSON_SIGNATURES,
};
pub use present::{
    issue_sd_jwt, issue_sd_jwt_with_disclosure_configuration, issue_sd_jwt_with_signer,
    issue_typed_sd_jwt, process_sd_jwt_payload, DecoyPolicy, DisclosureRecord, IssuedSdJwt,
    SdJwtDisclosureStrategy, SdJwtIssuanceInput, SdJwtIssuancePolicy, SdJwtIssuerType,
    SdJwtProcessingPolicy, SdJwtSaltSource, SecureRandomSaltSource, MAX_SD_JWT_PROCESSING_DEPTH,
    MAX_SD_JWT_PROCESSING_NODES,
};
pub use read_credential_selectors::{
    read_unverified_sd_jwt_credential_selectors, UnverifiedSdJwtCredentialSelectors,
};
/// Exact JWK type accepted by issuance-receipt holder-binding policy.
pub use reallyme_crypto::jwk::EcJwk as SdJwtReceiptEcJwk;
pub use reallyme_crypto::jwk::Jwk as SdJwtReceiptJwk;
pub use select_disclosures::{
    select_sd_jwt_disclosures, select_sd_jwt_disclosures_exact_scope, SdJwtClaimPathComponent,
    SelectedSdJwtDisclosures, MAX_REQUESTED_SD_JWT_PATHS, MAX_REQUESTED_SD_JWT_PATH_COMPONENTS,
    MAX_REQUESTED_SD_JWT_PATH_NAME_BYTES,
};
pub use validate_temporal_claims::{
    DEFAULT_SD_JWT_CLOCK_SKEW_SECONDS, MAX_SD_JWT_CLOCK_SKEW_SECONDS,
};
pub use verify::{
    verify_sd_jwt, verify_sd_jwt_json_serialization, SdJwtVerificationOptions, VerifiedSdJwt,
};
pub use verify_receipt::{
    parse_sd_jwt_issuer_x5c, verify_sd_jwt_credential, verify_sd_jwt_credential_with_x5c,
    verify_sd_jwt_credential_with_x5c_jwk, verify_sd_jwt_receipt, verify_sd_jwt_receipt_with_x5c,
    verify_sd_jwt_receipt_with_x5c_jwk, ValidatedSdJwtHolderBinding, VerifiedSdJwtCredential,
    VerifiedSdJwtReceipt,
};
pub use verify_receipt_policy::{
    SdJwtCredentialStatusVerifier, SdJwtCredentialVerificationPolicy,
    SdJwtReceiptVerificationPolicy, MAX_SD_JWT_EXPECTED_CLAIM_BYTES,
};
