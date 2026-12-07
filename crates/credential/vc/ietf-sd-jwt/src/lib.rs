// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! IETF SD-JWT VC issuance and verification helpers.
//!
//! This crate emits the SD-JWT wire format as defined by the IETF SD-JWT family:
//! `issuer-signed-jwt~disclosure~...~[kb-jwt]`
//!
//! Me Profile extension:
//! - Optional `me_zk` claim can carry a Merkle commitment binding used by
//!   Me Protocol ZK proof flows.
//! - This extension is additive and namespaced so standard SD-JWT verifiers
//!   can ignore it while Me verifiers can enforce it.
//! - The commitment root is stable for the lifetime of one issued credential.
//!   Revealing it directly in multiple presentations is correlatable. Wallets
//!   that require unlinkability must keep `me_zk` issuer-bound and present only
//!   circuit outputs that use verifier-specific freshness and context binding.

mod disclosure_json;
/// Typed issuance, disclosure, temporal, and verification errors.
pub mod error;
mod frame_compact_jwt;
mod guard_json;
/// IETF SD-JWT VC issuance.
pub mod issue;
/// ReallyMe Merkle-commitment extension for ZK-enabled credentials.
pub mod me_profile;
/// Disclosure payload representation and digest construction.
pub mod payload;
mod payload_json;
mod process_disclosures;
mod project_claims;
mod registered_claims;
/// RFC 9901 recursive selective-disclosure issuance and verification.
pub mod rfc9901;
mod rfc9901_json;
mod sensitive;
mod validate_temporal_claims;
/// IETF SD-JWT VC verification.
pub mod verify;

pub use error::IetfSdJwtVcError;
pub use issue::{
    issue_ietf_sd_jwt_vc, issue_ietf_sd_jwt_vc_with_signer, IetfSdJwtHashAlgorithm,
    IetfSdJwtIssueInput, IetfSdJwtIssueOutput, IetfSdJwtJwtType,
};
#[cfg(feature = "conformance-vectors")]
pub use issue::{
    issue_ietf_sd_jwt_vc_deterministic, issue_ietf_sd_jwt_vc_with_signer_deterministic,
};
pub use me_profile::{
    extract_me_profile_merkle_binding, insert_me_profile_merkle_binding,
    verify_me_profile_merkle_binding, MeProfileMerkleBinding, ME_PROFILE_EXTENSION_CLAIM,
};
pub use payload::SdJwtDisclosure;
/// Generated IETF Token Status List reference for SD-JWT VC issuance.
pub use reallyme_ssi_proto::generated::legacy_credential::SdJwtVcTokenStatusListReference as IetfSdJwtTokenStatusListReference;
#[cfg(feature = "conformance-vectors")]
pub use rfc9901::issue_rfc9901_sd_jwt_deterministic;
pub use rfc9901::{
    issue_rfc9901_sd_jwt, verify_rfc9901_sd_jwt, DecoyPolicy, DisclosureRecord, KbJwtBuildParams,
    KbJwtVerifyParams, Rfc9901IssueInput, SdJwtArtifact, SelectiveDisclosureStrategy,
    VerifiedRfc9901,
};
pub use validate_temporal_claims::{
    IetfSdJwtTemporalPolicy, DEFAULT_IETF_SD_JWT_CLOCK_SKEW_SECONDS,
    MAX_IETF_SD_JWT_CLOCK_SKEW_SECONDS,
};
pub use verify::{verify_ietf_sd_jwt_vc, VerifiedIetfSdJwtVc};
