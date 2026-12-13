// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::{
    identity::common::v1::IdentityStackError, identity_core::v1::IdentityCoreErrorReason,
};

use crate::catalogue::{
    AnnexViCatalogueBindingError, CatalogueError, CatalogueErrorReason, CatalogueIdentifierError,
    CatalogueSchemaDialectError,
};
use crate::{
    ConformanceError, IssuerInformationError, IssuerInformationErrorReason, WalletAssuranceError,
    WalletPseudonymAuthorizationError,
};

impl From<ConformanceError> for IdentityCoreErrorReason {
    fn from(reason: ConformanceError) -> Self {
        match reason {
            ConformanceError::InvalidAttestationType => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_ATTESTATION_TYPE,
            ConformanceError::MissingCategorySignal => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_MISSING_CATEGORY_SIGNAL,
            ConformanceError::InvalidCategorySignal => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_CATEGORY_SIGNAL,
            ConformanceError::InvalidIssuerIdentity => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_ISSUER_IDENTITY,
            ConformanceError::InvalidSubjectBinding => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_SUBJECT_BINDING,
            ConformanceError::InvalidTechnicalValidity => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_TECHNICAL_VALIDITY,
            ConformanceError::InvalidAdministrativeValidity => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_ADMINISTRATIVE_VALIDITY,
            ConformanceError::InvalidContext => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_CONTEXT,
            ConformanceError::InvalidSchema => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_SCHEMA,
            ConformanceError::InvalidAttestationIdentifier => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_ATTESTATION_IDENTIFIER,
            ConformanceError::InvalidIssuedOnBehalf => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_ISSUED_ON_BEHALF,
            ConformanceError::InvalidIssuanceTime => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_ISSUANCE_TIME,
            ConformanceError::InvalidUsageConstraints => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_USAGE_CONSTRAINTS,
            ConformanceError::InvalidAttributeEvidence => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_ATTRIBUTE_EVIDENCE,
            ConformanceError::InvalidRenewalService => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_RENEWAL_SERVICE,
            ConformanceError::InvalidAttributeMetadata => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_ATTRIBUTE_METADATA,
            ConformanceError::InvalidSelectiveDisclosure => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_SELECTIVE_DISCLOSURE,
            ConformanceError::InvalidHolderKeyBinding => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_HOLDER_KEY_BINDING,
            ConformanceError::InvalidIssuerSignature => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_ISSUER_SIGNATURE,
            ConformanceError::InvalidIssuerSignatureCertificateReference => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_ISSUER_SIGNATURE_CERTIFICATE_REFERENCE,
            ConformanceError::MissingStatus => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_MISSING_STATUS,
            ConformanceError::InvalidStatus => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_STATUS,
            ConformanceError::InvalidEuMdocStatusProfile => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_EU_MDOC_STATUS_PROFILE,
            ConformanceError::CorrelatableMdocStatusReference => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_CORRELATABLE_MDOC_STATUS_REFERENCE,
            ConformanceError::InvalidShortLivedExemption => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_SHORT_LIVED_EXEMPTION,
            ConformanceError::InvalidSdJwtProfile => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_SD_JWT_PROFILE,
            ConformanceError::InvalidMdocProfile => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_MDOC_PROFILE,
            ConformanceError::InvalidJsonLdProfile => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_JSON_LD_PROFILE,
            ConformanceError::InvalidX509AttributeCertificateProfile => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_X509_ATTRIBUTE_CERTIFICATE_PROFILE,
            ConformanceError::MissingMandatoryPidClaim => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_MISSING_MANDATORY_PID_CLAIM,
            ConformanceError::InvalidPidClaimEncoding => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_PID_CLAIM_ENCODING,
            ConformanceError::InvalidPidPortrait => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_PID_PORTRAIT,
            ConformanceError::InvalidPidMetadata => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_PID_METADATA,
            ConformanceError::InvalidPidSelectiveDisclosure => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_PID_SELECTIVE_DISCLOSURE,
            ConformanceError::InvalidPidIssuanceAuthorization => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_PID_ISSUANCE_AUTHORIZATION,
            ConformanceError::NonUniquePidAllocation => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_NON_UNIQUE_PID_ALLOCATION,
            ConformanceError::InvalidPidRevocation => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_PID_REVOCATION,
            ConformanceError::PortraitWarningRequired => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_PORTRAIT_WARNING_REQUIRED,
            ConformanceError::PortraitConfirmationRequired => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_PORTRAIT_CONFIRMATION_REQUIRED,
            ConformanceError::InvalidPortraitConfirmation => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_PORTRAIT_CONFIRMATION,
            ConformanceError::PortraitDisclosureDenied => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_PORTRAIT_DISCLOSURE_DENIED,
            ConformanceError::InvalidSdJwtPresentation => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_SD_JWT_PRESENTATION,
            ConformanceError::InvalidMdocPresentation => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_MDOC_PRESENTATION,
            ConformanceError::InvalidOpenId4VpPresentation => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_OPEN_ID4_VP_PRESENTATION,
            ConformanceError::InvalidEuMediatingApiProfile => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_EU_MEDIATING_API_PROFILE,
            ConformanceError::InvalidRelyingPartyRegistration => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_RELYING_PARTY_REGISTRATION,
            ConformanceError::RelyingPartyOverasking => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_RELYING_PARTY_OVERASKING,
            ConformanceError::ExplicitPresentationApprovalRequired => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_EXPLICIT_PRESENTATION_APPROVAL_REQUIRED,
            ConformanceError::InvalidIssuerMetadata => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_ISSUER_METADATA,
            ConformanceError::InvalidEuIssuanceProfile => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_EU_ISSUANCE_PROFILE,
            ConformanceError::InvalidReusePolicy => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_REUSE_POLICY,
            ConformanceError::InvalidEmbeddedDisclosurePolicy => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_EMBEDDED_DISCLOSURE_POLICY,
            ConformanceError::InvalidIssuanceFlow => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_ISSUANCE_FLOW,
            ConformanceError::InvalidNotificationRequest => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_NOTIFICATION_REQUEST,
            ConformanceError::InvalidCredentialProof => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_CREDENTIAL_PROOF,
            ConformanceError::MissingIssuanceCryptoSuite => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_MISSING_ISSUANCE_CRYPTO_SUITE,
            ConformanceError::WalletUserAuthenticationRequired => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_WALLET_USER_AUTHENTICATION_REQUIRED,
            ConformanceError::InvalidWalletAuthenticationState => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_WALLET_AUTHENTICATION_STATE,
            ConformanceError::InvalidWalletCryptographicCapabilities => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_WALLET_CRYPTOGRAPHIC_CAPABILITIES,
            ConformanceError::InvalidWalletTransactionLog => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_WALLET_TRANSACTION_LOG,
            ConformanceError::InvalidWalletAttestationProfile => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_WALLET_ATTESTATION_PROFILE,
            ConformanceError::InvalidWalletAttestationRevocation => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_WALLET_ATTESTATION_REVOCATION,
            ConformanceError::IncompleteWalletCredentialFormatSupport => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INCOMPLETE_WALLET_CREDENTIAL_FORMAT_SUPPORT,
            ConformanceError::InvalidWalletPseudonymAllocation => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_WALLET_PSEUDONYM_ALLOCATION,
            ConformanceError::InvalidNormativeRequirementIdentifier => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_NORMATIVE_REQUIREMENT_IDENTIFIER,
            ConformanceError::UnknownNormativeRequirement => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_UNKNOWN_NORMATIVE_REQUIREMENT,
            ConformanceError::InvalidNormativeRequirementRegistry => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_NORMATIVE_REQUIREMENT_REGISTRY,
        }
    }
}

impl From<CatalogueErrorReason> for IdentityCoreErrorReason {
    fn from(reason: CatalogueErrorReason) -> Self {
        match reason {
            CatalogueErrorReason::EmptyInput => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_CATALOGUE_EMPTY_INPUT
            }
            CatalogueErrorReason::ResourceLimitExceeded => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_CATALOGUE_RESOURCE_LIMIT_EXCEEDED
            }
            CatalogueErrorReason::InvalidJson => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_CATALOGUE_INVALID_JSON
            }
            CatalogueErrorReason::DuplicateJsonMember => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_CATALOGUE_DUPLICATE_JSON_MEMBER
            }
            CatalogueErrorReason::UnknownMember => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_CATALOGUE_UNKNOWN_MEMBER
            }
            CatalogueErrorReason::MissingMember => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_CATALOGUE_MISSING_MEMBER
            }
            CatalogueErrorReason::InvalidMember => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_CATALOGUE_INVALID_MEMBER
            }
            CatalogueErrorReason::InvalidUri => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_CATALOGUE_INVALID_URI
            }
            CatalogueErrorReason::InvalidUuid => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_CATALOGUE_INVALID_UUID
            }
            CatalogueErrorReason::EmptyCollection => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_CATALOGUE_EMPTY_COLLECTION
            }
            CatalogueErrorReason::DuplicateValue => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_CATALOGUE_DUPLICATE_VALUE
            }
            CatalogueErrorReason::MissingJsonSchemaDistribution => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_CATALOGUE_MISSING_JSON_SCHEMA_DISTRIBUTION
            }
            CatalogueErrorReason::FormatSchemaMismatch => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_CATALOGUE_FORMAT_SCHEMA_MISMATCH
            }
        }
    }
}

impl From<IssuerInformationErrorReason> for IdentityCoreErrorReason {
    fn from(reason: IssuerInformationErrorReason) -> Self {
        match reason {
            IssuerInformationErrorReason::EmptyIssuerInformation => Self::IDENTITY_CORE_ERROR_REASON_EUDI_ISSUER_INFORMATION_EMPTY_ISSUER_INFORMATION,
            IssuerInformationErrorReason::ResourceLimitExceeded => Self::IDENTITY_CORE_ERROR_REASON_EUDI_ISSUER_INFORMATION_RESOURCE_LIMIT_EXCEEDED,
            IssuerInformationErrorReason::InvalidFormat => Self::IDENTITY_CORE_ERROR_REASON_EUDI_ISSUER_INFORMATION_INVALID_FORMAT,
            IssuerInformationErrorReason::MissingRegistrarDataset => Self::IDENTITY_CORE_ERROR_REASON_EUDI_ISSUER_INFORMATION_MISSING_REGISTRAR_DATASET,
            IssuerInformationErrorReason::InvalidRegistrarDataset => Self::IDENTITY_CORE_ERROR_REASON_EUDI_ISSUER_INFORMATION_INVALID_REGISTRAR_DATASET,
            IssuerInformationErrorReason::InvalidIdentifier => Self::IDENTITY_CORE_ERROR_REASON_EUDI_ISSUER_INFORMATION_INVALID_IDENTIFIER,
            IssuerInformationErrorReason::InvalidServiceDescription => Self::IDENTITY_CORE_ERROR_REASON_EUDI_ISSUER_INFORMATION_INVALID_SERVICE_DESCRIPTION,
            IssuerInformationErrorReason::InvalidRegistryUri => Self::IDENTITY_CORE_ERROR_REASON_EUDI_ISSUER_INFORMATION_INVALID_REGISTRY_URI,
            IssuerInformationErrorReason::InvalidProvidedAttestation => Self::IDENTITY_CORE_ERROR_REASON_EUDI_ISSUER_INFORMATION_INVALID_PROVIDED_ATTESTATION,
            IssuerInformationErrorReason::InvalidRegistrationCertificate => Self::IDENTITY_CORE_ERROR_REASON_EUDI_ISSUER_INFORMATION_INVALID_REGISTRATION_CERTIFICATE,
        }
    }
}

impl From<CatalogueError> for IdentityCoreErrorReason {
    fn from(error: CatalogueError) -> Self {
        error.reason().into()
    }
}

impl From<IssuerInformationError> for IdentityCoreErrorReason {
    fn from(error: IssuerInformationError) -> Self {
        error.reason().into()
    }
}

impl From<ConformanceError> for IdentityStackError {
    fn from(error: ConformanceError) -> Self {
        IdentityCoreErrorReason::from(error).into()
    }
}

impl From<CatalogueError> for IdentityStackError {
    fn from(error: CatalogueError) -> Self {
        IdentityCoreErrorReason::from(error).into()
    }
}

impl From<IssuerInformationError> for IdentityStackError {
    fn from(error: IssuerInformationError) -> Self {
        IdentityCoreErrorReason::from(error).into()
    }
}

impl From<WalletPseudonymAuthorizationError> for IdentityCoreErrorReason {
    fn from(error: WalletPseudonymAuthorizationError) -> Self {
        match error {
            WalletPseudonymAuthorizationError::InvalidAllocation => Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_WALLET_PSEUDONYM_ALLOCATION,
            WalletPseudonymAuthorizationError::WrongRelyingParty | WalletPseudonymAuthorizationError::LegalIdentificationRequired => Self::IDENTITY_CORE_ERROR_REASON_POLICY_VIOLATION,
            WalletPseudonymAuthorizationError::InvalidPurpose => Self::IDENTITY_CORE_ERROR_REASON_INVALID_INPUT,
        }
    }
}

impl From<AnnexViCatalogueBindingError> for IdentityCoreErrorReason {
    fn from(error: AnnexViCatalogueBindingError) -> Self {
        match error {
            AnnexViCatalogueBindingError::Registration => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_RELYING_PARTY_REGISTRATION
            }
            AnnexViCatalogueBindingError::Catalogue(source) => source.into(),
            AnnexViCatalogueBindingError::Identifier(source) => source.into(),
            AnnexViCatalogueBindingError::SemanticBinding
            | AnnexViCatalogueBindingError::AuthenticSource => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_REGISTRATION_SEMANTIC_BINDING_MISMATCH
            }
            AnnexViCatalogueBindingError::SchemaBinding => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_CATALOGUE_FORMAT_SCHEMA_MISMATCH
            }
            AnnexViCatalogueBindingError::Dialect(source) => source.into(),
        }
    }
}

impl From<CatalogueIdentifierError> for IdentityCoreErrorReason {
    fn from(error: CatalogueIdentifierError) -> Self {
        match error {
            CatalogueIdentifierError::Layout => Self::IDENTITY_CORE_ERROR_REASON_UNSUPPORTED_FORMAT,
            CatalogueIdentifierError::Namespace => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_CATALOGUE_INVALID_URI
            }
            CatalogueIdentifierError::Component => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_CATALOGUE_INVALID_MEMBER
            }
        }
    }
}

impl From<CatalogueSchemaDialectError> for IdentityCoreErrorReason {
    fn from(error: CatalogueSchemaDialectError) -> Self {
        match error {
            CatalogueSchemaDialectError::Document(source) => source.into(),
            CatalogueSchemaDialectError::Dialect | CatalogueSchemaDialectError::Vocabulary => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_SCHEMA
            }
        }
    }
}

impl From<WalletAssuranceError> for IdentityCoreErrorReason {
    fn from(error: WalletAssuranceError) -> Self {
        match error {
            WalletAssuranceError::MissingChoice | WalletAssuranceError::EmptyEvidence => {
                Self::IDENTITY_CORE_ERROR_REASON_EUDI_CONFORMANCE_INVALID_WALLET_ATTESTATION_PROFILE
            }
            WalletAssuranceError::EvidenceTooLarge => {
                Self::IDENTITY_CORE_ERROR_REASON_RESOURCE_LIMIT_EXCEEDED
            }
        }
    }
}
