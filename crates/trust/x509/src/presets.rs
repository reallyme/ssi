// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    AuthorityInformationAccessRequirement, CertificatePolicyId, DistinguishedNameRequirement,
    EtsiAlgorithmPolicy, ExtendedKeyUsagePurpose, ExtensionCriticality, KnownCertificateExtension,
    LeafExtensionCriticalityRequirement, LeafKeyIdentifierRequirement, LeafKeyUsageRequirement,
    LeafNameRequirement, PublicKeyAlgorithm, QcStatementId, QcType, QscdStatementRequirement,
    RequiredCertificateExtension, RevocationPointerRequirement, SignatureAlgorithm,
    TrustAnchorRequirement, WrpacProfileRequirement, X509Policy,
};

include!("generated/presets_symbols_api.rs");

include!("generated/presets_models_api.rs");

include!("generated/presets_operations_api.rs");

fn tsl_signer_policy_impl() -> X509Policy {
    X509Policy {
        minimum_rsa_bits: Some(2_048),
        minimum_ec_bits: Some(256),
        allowed_public_key_algorithms: approved_public_key_algorithms(),
        allowed_signature_algorithms: approved_signature_algorithms(),
        etsi_algorithm_policy: EtsiAlgorithmPolicy::Ts119312V211,
        trust_anchor_requirement: TrustAnchorRequirement::Rfc5280Ca,
        ..X509Policy::default()
    }
}

fn eu_policy_impl(p: EuPreset) -> X509Policy {
    match p {
        EuPreset::Qwac => X509Policy {
            require_v3: true,
            reject_unknown_critical_extensions: true,
            require_leaf_not_ca: true,
            require_intermediate_ca: true,
            trust_anchor_requirement: TrustAnchorRequirement::Rfc5280Ca,

            // A QWAC authenticates a TLS website and therefore requires the
            // serverAuth extended-key-usage purpose.
            required_leaf_eku_any_of: vec![ExtendedKeyUsagePurpose::ServerAuthentication],

            // TLS authentication requires the leaf key to permit signatures.
            require_leaf_digital_signature: true,

            // ETSI EN 319 411-2 defines three accepted QWAC policy families.
            required_policy_any_of: vec![
                CertificatePolicyId::QevcpWeb,
                CertificatePolicyId::QncpWeb,
                CertificatePolicyId::QncpWebGeneric,
            ],

            // ETSI EN 319 412-5 requires compliance and website-authentication
            // qualified-certificate statements.
            required_qc_statement_ids: vec![QcStatementId::Compliance, QcStatementId::Type],
            required_qc_type_any_of: vec![QcType::WebAuthentication],
            minimum_rsa_bits: Some(2048),
            minimum_ec_bits: Some(256),
            allowed_public_key_algorithms: approved_public_key_algorithms(),
            allowed_signature_algorithms: approved_signature_algorithms(),
            leaf_name_requirement: LeafNameRequirement::DnsOrIp,
            leaf_key_identifier_requirement: LeafKeyIdentifierRequirement::None,
            authority_information_access_requirement: AuthorityInformationAccessRequirement::None,
            qscd_statement_requirement: QscdStatementRequirement::None,
            revocation_pointer_requirement: RevocationPointerRequirement::None,
            ..X509Policy::default()
        },

        EuPreset::Qsealc => X509Policy {
            require_v3: true,
            reject_unknown_critical_extensions: true,
            require_leaf_not_ca: true,
            require_intermediate_ca: true,
            trust_anchor_requirement: TrustAnchorRequirement::Rfc5280Ca,

            // Electronic seals require the leaf key to permit signatures.
            require_leaf_digital_signature: true,

            // The qualified-seal profile does not require an extended key usage.
            required_leaf_eku_any_of: vec![],

            // Qualified electronic seals use legal-person policy identifiers.
            required_policy_any_of: vec![
                CertificatePolicyId::QcpLegalPerson,
                CertificatePolicyId::QcpLegalPersonQscd,
            ],

            // Compliance and electronic-seal type statements are mandatory;
            // QSCD policy identifiers additionally require QcSSCD.
            required_qc_statement_ids: vec![QcStatementId::Compliance, QcStatementId::Type],
            required_qc_type_any_of: vec![QcType::ElectronicSeal],
            minimum_rsa_bits: Some(2048),
            minimum_ec_bits: Some(256),
            allowed_public_key_algorithms: approved_public_key_algorithms(),
            allowed_signature_algorithms: approved_signature_algorithms(),
            leaf_name_requirement: LeafNameRequirement::None,
            leaf_key_identifier_requirement: LeafKeyIdentifierRequirement::None,
            authority_information_access_requirement: AuthorityInformationAccessRequirement::None,
            qscd_statement_requirement: QscdStatementRequirement::WhenQscdPolicy,
            revocation_pointer_requirement: RevocationPointerRequirement::None,
            ..X509Policy::default()
        },

        EuPreset::Qsigc => X509Policy {
            require_v3: true,
            reject_unknown_critical_extensions: true,
            require_leaf_not_ca: true,
            require_intermediate_ca: true,
            trust_anchor_requirement: TrustAnchorRequirement::Rfc5280Ca,

            leaf_subject_name_requirement: DistinguishedNameRequirement::NaturalPerson,

            // Electronic signatures require the leaf key to permit signatures.
            require_leaf_digital_signature: true,

            required_leaf_eku_any_of: vec![],

            required_policy_any_of: vec![
                CertificatePolicyId::QcpNaturalPerson,
                CertificatePolicyId::QcpNaturalPersonQscd,
            ],

            required_qc_statement_ids: vec![QcStatementId::Compliance, QcStatementId::Type],
            required_qc_type_any_of: vec![QcType::ElectronicSignature],
            minimum_rsa_bits: Some(2048),
            minimum_ec_bits: Some(256),
            allowed_public_key_algorithms: approved_public_key_algorithms(),
            allowed_signature_algorithms: approved_signature_algorithms(),
            leaf_name_requirement: LeafNameRequirement::None,
            leaf_key_identifier_requirement: LeafKeyIdentifierRequirement::None,
            authority_information_access_requirement: AuthorityInformationAccessRequirement::None,
            qscd_statement_requirement: QscdStatementRequirement::WhenQscdPolicy,
            revocation_pointer_requirement: RevocationPointerRequirement::None,
            ..X509Policy::default()
        },
    }
}

fn eudi_policy_impl(profile: EudiCertificateProfile) -> X509Policy {
    match profile {
        EudiCertificateProfile::PidProviderSignerV1 => pid_or_wallet_policy(QcType::PidProvider),
        EudiCertificateProfile::WalletProviderSignerV1 => {
            pid_or_wallet_policy(QcType::WalletProvider)
        }
        EudiCertificateProfile::WrpacLeafV1 => X509Policy {
            required_leaf_extensions: vec![
                required_extension(
                    KnownCertificateExtension::KeyUsage,
                    ExtensionCriticality::Either,
                ),
                required_extension(
                    KnownCertificateExtension::AuthorityKeyIdentifier,
                    ExtensionCriticality::NonCritical,
                ),
                required_extension(
                    KnownCertificateExtension::CertificatePolicies,
                    ExtensionCriticality::NonCritical,
                ),
                required_extension(
                    KnownCertificateExtension::SubjectAlternativeName,
                    ExtensionCriticality::NonCritical,
                ),
                required_extension(
                    KnownCertificateExtension::AuthorityInformationAccess,
                    ExtensionCriticality::NonCritical,
                ),
            ],
            leaf_key_usage_requirement: LeafKeyUsageRequirement::WrpacTypeAbf,
            require_positive_leaf_serial: true,
            leaf_extension_criticality_requirement:
                LeafExtensionCriticalityRequirement::EudiEndEntity,
            leaf_issuer_name_requirement: DistinguishedNameRequirement::IssuingAuthority,
            require_leaf_not_self_issued: true,
            allowed_public_key_algorithms: approved_public_key_algorithms(),
            allowed_signature_algorithms: approved_signature_algorithms(),
            etsi_algorithm_policy: EtsiAlgorithmPolicy::Ts119312V211,
            minimum_rsa_bits: Some(2048),
            minimum_ec_bits: Some(256),
            leaf_name_requirement: LeafNameRequirement::UriEmailOrTelephone,
            leaf_key_identifier_requirement: LeafKeyIdentifierRequirement::Authority,
            authority_information_access_requirement:
                AuthorityInformationAccessRequirement::CaIssuers,
            revocation_pointer_requirement: RevocationPointerRequirement::OcspOrCrl,
            wrpac_profile_requirement: WrpacProfileRequirement::Version1,
            forbid_no_rev_avail: true,
            require_certificate_policy_cps_uri: true,
            trust_anchor_requirement: TrustAnchorRequirement::EudiProviderCa,
            ..X509Policy::default()
        },
        EudiCertificateProfile::ProviderCaV1 => X509Policy {
            require_leaf_not_ca: false,
            trust_anchor_requirement: TrustAnchorRequirement::EudiProviderCa,
            allowed_public_key_algorithms: approved_public_key_algorithms(),
            allowed_signature_algorithms: approved_signature_algorithms(),
            etsi_algorithm_policy: EtsiAlgorithmPolicy::Ts119312V211,
            minimum_rsa_bits: Some(2048),
            minimum_ec_bits: Some(256),
            ..X509Policy::default()
        },
    }
}

fn pid_or_wallet_policy(required_qc_type: QcType) -> X509Policy {
    X509Policy {
        required_leaf_extensions: vec![
            required_extension(
                KnownCertificateExtension::KeyUsage,
                ExtensionCriticality::Either,
            ),
            required_extension(
                KnownCertificateExtension::SubjectKeyIdentifier,
                ExtensionCriticality::NonCritical,
            ),
            required_extension(
                KnownCertificateExtension::AuthorityKeyIdentifier,
                ExtensionCriticality::NonCritical,
            ),
            required_extension(
                KnownCertificateExtension::CertificatePolicies,
                ExtensionCriticality::NonCritical,
            ),
            required_extension(
                KnownCertificateExtension::QcStatements,
                ExtensionCriticality::NonCritical,
            ),
        ],
        leaf_key_usage_requirement: LeafKeyUsageRequirement::PidOrWalletTypeAbcf,
        require_positive_leaf_serial: true,
        leaf_extension_criticality_requirement: LeafExtensionCriticalityRequirement::EudiEndEntity,
        leaf_subject_name_requirement: DistinguishedNameRequirement::NaturalOrLegalPerson,
        leaf_issuer_name_requirement: DistinguishedNameRequirement::IssuingAuthorityOrSelfIssued,
        required_qc_statement_ids: vec![QcStatementId::Type],
        required_qc_type_any_of: vec![required_qc_type],
        minimum_rsa_bits: Some(2048),
        minimum_ec_bits: Some(256),
        allowed_public_key_algorithms: approved_public_key_algorithms(),
        allowed_signature_algorithms: approved_signature_algorithms(),
        etsi_algorithm_policy: EtsiAlgorithmPolicy::Ts119312V211,
        leaf_key_identifier_requirement: LeafKeyIdentifierRequirement::SubjectAndAuthority,
        authority_information_access_requirement:
            AuthorityInformationAccessRequirement::CaIssuersUnlessSelfIssued,
        ..X509Policy::default()
    }
}

const fn required_extension(
    kind: KnownCertificateExtension,
    criticality: ExtensionCriticality,
) -> RequiredCertificateExtension {
    RequiredCertificateExtension { kind, criticality }
}

fn approved_public_key_algorithms() -> Vec<PublicKeyAlgorithm> {
    // The versioned ETSI profiles intentionally admit only algorithm families
    // backed by the configured reallyme-crypto native/wasm feature lanes.
    vec![PublicKeyAlgorithm::Rsa, PublicKeyAlgorithm::Ec]
}

fn approved_signature_algorithms() -> Vec<SignatureAlgorithm> {
    vec![
        SignatureAlgorithm::RsaPkcs1Sha256,
        SignatureAlgorithm::RsaPkcs1Sha384,
        SignatureAlgorithm::RsaPkcs1Sha512,
        SignatureAlgorithm::RsaPss,
        SignatureAlgorithm::EcdsaSha256,
        SignatureAlgorithm::EcdsaSha384,
        SignatureAlgorithm::EcdsaSha512,
    ]
}
