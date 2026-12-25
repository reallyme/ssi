// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    error::{X509MissingField, X509PolicyFailure},
    CertificateExtensionKind, CertificatePolicyId, CertificateVersion, DistinguishedName,
    ExtendedKeyUsagePurpose, KeyUsage, NameAttributeKind, NameAttributeValue, PublicKeyAlgorithm,
    PublicKeyProfile, QcStatementId, QcType, RsaPssHashAlgorithm, RsaPssMaskGenerationAlgorithm,
    SignatureAlgorithm, X509Chain, X509Error, X509ResourceLimit, MAX_X509_CHAIN_CERTIFICATES,
};
use asn1_rs::{Any, Class, FromDer, PrintableString, Tag};
use time::OffsetDateTime;

include!("generated/policy_models_api.rs");

impl Default for X509Policy {
    fn default() -> Self {
        Self {
            require_v3: true,
            reject_unknown_critical_extensions: true,
            require_leaf_not_ca: true,
            require_intermediate_ca: true,
            required_leaf_eku_any_of: Vec::new(),
            require_leaf_digital_signature: false,
            required_leaf_extensions: Vec::new(),
            leaf_key_usage_requirement: LeafKeyUsageRequirement::None,
            leaf_subject_name_requirement: DistinguishedNameRequirement::None,
            leaf_issuer_name_requirement: DistinguishedNameRequirement::None,
            require_leaf_not_self_issued: false,
            require_positive_leaf_serial: false,
            leaf_extension_criticality_requirement: LeafExtensionCriticalityRequirement::None,

            required_policy_any_of: Vec::new(),
            required_qc_statement_ids: Vec::new(),
            required_qc_type_any_of: Vec::new(),
            minimum_rsa_bits: None,
            minimum_ec_bits: None,
            allowed_public_key_algorithms: Vec::new(),
            allowed_signature_algorithms: Vec::new(),
            etsi_algorithm_policy: EtsiAlgorithmPolicy::None,
            leaf_name_requirement: LeafNameRequirement::None,
            leaf_key_identifier_requirement: LeafKeyIdentifierRequirement::None,
            authority_information_access_requirement: AuthorityInformationAccessRequirement::None,
            qscd_statement_requirement: QscdStatementRequirement::None,
            revocation_pointer_requirement: RevocationPointerRequirement::None,
            wrpac_profile_requirement: WrpacProfileRequirement::None,
            forbid_no_rev_avail: false,
            require_certificate_policy_cps_uri: false,
            trust_anchor_requirement: TrustAnchorRequirement::None,
        }
    }
}

include!("policy/evaluate.rs");
include!("policy/intermediate_algorithms.rs");
include!("policy/helpers.rs");
