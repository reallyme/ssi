// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

// Native output ownership is chosen by the SDK. Only compiled fields may
// determine a member name, order, presence or cardinality.
const groups = {
  "delivery/web/core/src/google_wallet/model": ["GoogleWalletObject", "Header", "TextModule"],
  "envelopes/mdoc/src/verify": ["VerifiedMdocDeviceResponse"],
  "eudi/rp-registration/src/model/payload": ["RegistryPayload", "RegistryPagination"],
  "delivery/core/src/model": ["DeliveryPayload", "DeliveryIntent", "DeliveryTarget", "DeliveryEnvelope"],
  "delivery/web/core/src/qr": ["QrPayload"],
  "trust/api/src/qualified_signature/workflow/create_signature": ["QualifiedSigningProviderResult"],

  "claims/src/commands/section_01": ["ClaimsValidationResult", "ClaimsNormalizeResult", "ClaimsMapResult", "ClaimsRedactResult", "ClaimsSensitivityResult", "ClaimsLocalizeResult"],
  "credential/src/commands/section_01": ["CredentialCheckResult", "CredentialValidationResult", "CredentialStatusResult", "CredentialEvidenceValidationInput"],
  "credential/src/committed/issue/section_01": ["IssueResult", "IssueInput"],
  "credential/src/committed/precomputed_commitment": ["PrecomputedCommitmentIssueResult"],
  "credential/src/committed/verify": ["VerifyResult"],
  "credential/vc/ietf-sd-jwt/src/rfc9901/verify_key_binding": ["KbJwtBuildParams", "KbJwtVerifyParams"],
  "credential/vc/jwt/src/validate_temporal": ["VcJwtVerificationOptions"],
  "credential/vc/jwt/src/vc_jwt": ["VcJwtPayload"],
  "delivery/siop/core/src/model": ["SiopIdTokenClaims"],
  "did/core/api/src/dereference": ["DidDereferenceResult"],
  "did/core/api/src/domain": ["SingleDomainValidationResult"],
  "did/core/api/src/resolve/section_01": ["DidResolutionResult", "SensitiveDidResolutionResult"],
  "did/core/api/src/update": ["DeactivationResult", "UpdateConfig", "RelationshipAssignmentConfig"],
  "did/core/engine/src/create/section_01": ["CreateOptions", "CreateResult", "ServiceInput", "DomainVerificationInput"],
  "did/core/engine/src/update/engine/section_01": ["UpdateOptions"],
  "did/core/engine/src/validate/attestation": ["AttestationValidationResult", "AttestationPolicyValidationResult"],
  "did/core/engine/src/validate/core": ["CoreValidationResult"],
  "did/core/engine/src/validate/data_integrity_proof": ["DataIntegrityProofValidationResult"],
  "did/core/engine/src/validate/did_document": ["FullValidationResult"],
  "did/core/engine/src/validate/projection": ["ProjectionValidationResult"],
  "did/core/engine/src/validate/service": ["ServiceValidationResult"],
  "did/core/engine/src/validate/structure": ["StructureValidationResult"],
  "did/core/engine/src/validate/update_policy": ["UpdatePolicyValidationResult"],
  "did/core/engine/src/validate/verification_method": ["VerificationMethodValidationResult"],
  "did/methods/ebsi/src/dereference": ["DidEbsiDereferenceResult"],
  "did/methods/ebsi/src/registry": ["DidEbsiRegistryWriteResult"],
  "did/methods/web/src/dereference": ["DidWebDereferenceResult"],
  "did/methods/web/src/provider": ["DidWebPublicationResult"],
  "did/methods/web/src/resolution": ["DidWebResolutionResult"],
  "envelopes/jwt_vc/src/claims": ["JwtVcPayload"],
  "envelopes/jwt_vc/src/verify": ["JwtVcVerificationOptions"],
  "envelopes/mdoc/src/model": ["MdocDeviceResponse"],
  "envelopes/sd_jwt/src/holder_binding": ["KeyBindingVerificationOptions", "KeyBindingJwtBuildOptions", "KeyBindingJwtSignerOptions"],
  "envelopes/sd_jwt/src/verify": ["SdJwtVerificationOptions"],
  "oauth/src/attestation_client_auth": ["AttestationPopHeader", "AttestationPopClaims"],
  "oauth/src/dpop": ["DpopHeader", "DpopClaims"],
  "oauth/src/par": ["AdditionalAuthorizationParameters"],
  "presentation/api/src/commands/section_01": ["PresentationCheckResult"],
  "presentation/api/src/commands/section_02": ["PresentationCredentialResult", "PresentationVerificationResult"],
  "status/src/token_status_list/model": ["TokenStatusListPayload", "TokenStatusListClaims"],
  "trust/x509/src/model/describe_algorithms": ["RsaPssParameters"],
  "claims/src/commitment/section_01": ["ClaimCommitmentBuildInput"],
  "credential/src/verify": ["CredentialVerificationInput", "CredentialRevocationVerificationInput", "CredentialStatusListPolicyInput", "CredentialStatusListPolicyStatusInput"],
  "credential/vc/api/src/model": ["JwtIssuerConfig", "IetfSdJwtIssuerConfig"],
  "credential/vc/ietf-sd-jwt/src/issue/section_01": ["IetfSdJwtIssueInput", "IetfSdJwtIssueOutput"],
  "credential/vc/ietf-sd-jwt/src/rfc9901/section_01": ["Rfc9901IssueInput"],
  "delivery/contact/api/src/contact": ["BuildContactMessageInput", "BuiltContactMessage"],
  "delivery/contact/core/src/model": ["ContactMessage"],
  "delivery/siop/core/src/build": ["BuildSiopAuthenticationRequestInput"],
  "delivery/web/core/src/google_wallet/save": ["GoogleWalletSaveConfig"],
  "delivery/web/validator/src/validator": ["WebValidationInput", "WebValidationResult"],
  "did/core/api/src/create": ["CreateConfig", "UpdatePolicyInput"],
  "did/methods/web/src/method": ["WebDidInput"],
  "disclosure-policy/src/satisfaction": ["DerivationInput"],
  "envelopes/data_integrity/src/sign": ["DataIntegritySignInput"],
  "envelopes/data_integrity/src/verify": ["DataIntegrityVerifyInput"],
  "envelopes/jwt_vc/src/issue": ["JwtVcIssueInput"],
  "envelopes/mdoc/src/device_auth": ["DeviceAuthenticationInput", "DeviceAuthenticationValidationInput"],
  "envelopes/mdoc/src/issue": ["MdocIssueConfig"],
  "envelopes/mdoc/src/present": ["BuildMdocDeviceResponseInput"],
  "envelopes/profiles/src/profile": ["EnvelopeProfileInput"],
  "envelopes/sd_jwt/src/present/section_01": ["SdJwtIssuanceInput"],
  "eudi/rp-registration/src/registry": ["RegistryAuthenticationInput", "RegistryIntendedUseQuery"],
  "eudi/rp-registration/src/wrprc/proof": ["RegistrationCertificateJadesAuthenticationInput", "RegistrationCertificateCoseAuthenticationInput"],
  "presentation/policy/src/plan": ["PresentationDerivationInput"],
  "presentation/sd-jwt/src/build": ["KbJwtBindingInput"],
  "presentation/validator/src/validator": ["VpValidationInput"],
  "status/src/bitstring_status_list/model": ["BitstringStatusMessage"],
  "trust/core/src/model": ["TrustConfig"],
  "trust/jades/src/model": ["JadesValidationInput", "JadesAuthenticationInput"],
  "trust/x509/src/tsl": ["TslServicePolicyInput"],
};

const traits = {
  "GoogleWalletObject": ["", false],
  "Header": ["", false],
  "TextModule": ["", false],

  "RegistryPagination": ["Zeroize, ZeroizeOnDrop", false],
  "RegistryPayload": ["Zeroize, ZeroizeOnDrop", false],
  "VerifiedMdocDeviceResponse": ["Eq, PartialEq", false],
  "SensitiveDidResolutionResult": ["", false],
  DeliveryPayload: ["PartialEq, Eq, Zeroize, ZeroizeOnDrop", false],
  DeliveryIntent: ["Debug, Clone, Copy, PartialEq, Eq, Zeroize", false],
  DeliveryTarget: ["Debug, Clone, Copy, PartialEq, Eq, Zeroize", false],
  DeliveryEnvelope: ["PartialEq, Eq, Zeroize, ZeroizeOnDrop", false],
  QrPayload: ["PartialEq, Eq", false],
  WebValidationResult: ["Debug", false],
  QualifiedSigningProviderResult: ["", false],

  "ClaimsValidationResult": ["Clone, Debug, Eq, PartialEq", false],
  "ClaimsNormalizeResult": ["PartialEq, Zeroize, ZeroizeOnDrop", false],
  "ClaimsMapResult": ["PartialEq, Zeroize, ZeroizeOnDrop", false],
  "ClaimsRedactResult": ["PartialEq, Zeroize, ZeroizeOnDrop", false],
  "ClaimsSensitivityResult": ["Clone, Debug, Eq, PartialEq", false],
  "ClaimsLocalizeResult": ["Clone, Debug, Eq, PartialEq", false],
  "CredentialCheckResult": ["Clone, Debug, Eq, PartialEq", false],
  "CredentialValidationResult": ["Clone, Debug, Eq, PartialEq", false],
  "CredentialStatusResult": ["Clone, Debug, Eq, PartialEq", false],
  "IssueResult": ["Debug", false],
  "PrecomputedCommitmentIssueResult": ["", false],
  "VerifyResult": ["Debug, Clone", false],
  "KbJwtBuildParams": ["", true],
  "KbJwtVerifyParams": ["", true],
  "VcJwtVerificationOptions": ["Debug, Clone, Copy, PartialEq, Eq", false],
  "VcJwtPayload": ["Clone, Zeroize", false],
  "SiopIdTokenClaims": ["PartialEq, Eq, Zeroize, ZeroizeOnDrop", false],
  "DidDereferenceResult": ["Debug, Clone", false],
  "SingleDomainValidationResult": ["Debug", false],
  "DidResolutionResult": ["Debug, Clone", false],
  "DeactivationResult": ["Debug", false],
  "CreateOptions": ["Debug, Clone", false],
  "CreateResult": ["Debug, Clone", false],
  "UpdateOptions": ["", true],
  "AttestationValidationResult": ["Debug", false],
  "AttestationPolicyValidationResult": ["Debug", false],
  "CoreValidationResult": ["Debug", false],
  "DataIntegrityProofValidationResult": ["Debug, Clone", false],
  "FullValidationResult": ["", false],
  "ProjectionValidationResult": ["Debug", false],
  "ServiceValidationResult": ["Debug, Clone", false],
  "StructureValidationResult": ["Debug, Clone", false],
  "UpdatePolicyValidationResult": ["Debug, Clone", false],
  "VerificationMethodValidationResult": ["Debug, Clone", false],
  "DidEbsiDereferenceResult": ["", false],
  "DidEbsiRegistryWriteResult": ["", false],
  "DidWebDereferenceResult": ["", false],
  "DidWebPublicationResult": ["", false],
  "DidWebResolutionResult": ["", false],
  "JwtVcPayload": ["PartialEq, Eq, Zeroize, ZeroizeOnDrop", false],
  "JwtVcVerificationOptions": ["Debug, Clone, Copy, PartialEq, Eq", false],
  "MdocDeviceResponse": ["Clone, Eq, PartialEq", false],
  "KeyBindingVerificationOptions": ["Clone, Copy", true],
  "KeyBindingJwtBuildOptions": ["Clone, Copy", true],
  "KeyBindingJwtSignerOptions": ["", true],
  "SdJwtVerificationOptions": ["Debug, Clone, Copy", true],
  "AttestationPopHeader": ["PartialEq, Eq", false],
  "AttestationPopClaims": ["PartialEq, Eq", false],
  "DpopHeader": ["PartialEq", false],
  "DpopClaims": ["PartialEq, Eq", false],
  "AdditionalAuthorizationParameters": ["PartialEq, Eq, Default", false],
  "PresentationCheckResult": ["Clone, Debug, Eq, PartialEq", false],
  "PresentationCredentialResult": ["Eq, PartialEq", false],
  "PresentationVerificationResult": ["Eq, PartialEq", false],
  "TokenStatusListPayload": ["Clone, Eq, PartialEq, Zeroize, ZeroizeOnDrop", false],
  "TokenStatusListClaims": ["Clone, Eq, PartialEq, Zeroize, ZeroizeOnDrop", false],
  "RsaPssParameters": ["Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop", false],
  "ClaimCommitmentBuildInput": ["", true],
  "CredentialEvidenceValidationInput": ["", true],
  "IssueInput": ["Debug", false],
  "CredentialVerificationInput": ["", true],
  "CredentialRevocationVerificationInput": ["", true],
  "CredentialStatusListPolicyInput": ["", true],
  "CredentialStatusListPolicyStatusInput": ["", true],
  "JwtIssuerConfig": ["", false],
  "IetfSdJwtIssuerConfig": ["", false],
  "IetfSdJwtIssueInput": ["", false],
  "IetfSdJwtIssueOutput": ["", false],
  "Rfc9901IssueInput": ["", false],
  "BuildContactMessageInput": ["Zeroize, ZeroizeOnDrop", false],
  "BuiltContactMessage": ["Zeroize, ZeroizeOnDrop", false],
  "ContactMessage": ["Zeroize, ZeroizeOnDrop", false],
  "BuildSiopAuthenticationRequestInput": ["Zeroize, ZeroizeOnDrop", false],
  "GoogleWalletSaveConfig": ["Debug, Clone", false],
  "WebValidationInput": ["", true],
  "CreateConfig": ["", false],
  "UpdatePolicyInput": ["", false],
  "UpdateConfig": ["Debug, Clone", false],
  "RelationshipAssignmentConfig": ["Debug, Clone, Default", false],
  "ServiceInput": ["Debug, Clone", false],
  "DomainVerificationInput": ["Debug, Clone", false],
  "WebDidInput": ["Debug, Clone, PartialEq, Eq", true],
  "DerivationInput": ["Debug, Clone, PartialEq, Eq", false],
  "DataIntegritySignInput": ["Clone, Copy", true],
  "DataIntegrityVerifyInput": ["Debug, Clone, Copy", true],
  "JwtVcIssueInput": ["Clone, Copy", true],
  "DeviceAuthenticationInput": ["", true],
  "DeviceAuthenticationValidationInput": ["", true],
  "MdocIssueConfig": ["Clone, Eq, PartialEq, Zeroize", false],
  "BuildMdocDeviceResponseInput": ["Clone, Eq, PartialEq", false],
  "EnvelopeProfileInput": ["Clone, Copy, Debug, Eq, PartialEq", true],
  "SdJwtIssuanceInput": ["", true],
  "RegistryAuthenticationInput": ["", true],
  "RegistryIntendedUseQuery": ["Clone, Copy", true],
  "RegistrationCertificateJadesAuthenticationInput": ["", true],
  "RegistrationCertificateCoseAuthenticationInput": ["", true],
  "PresentationDerivationInput": ["Debug, Clone, PartialEq, Eq", false],
  "KbJwtBindingInput": ["Clone", true],
  "VpValidationInput": ["", true],
  "BitstringStatusMessage": ["", false],
  "TrustConfig": ["Debug, Clone", false],
  "JadesValidationInput": ["", true],
  "JadesAuthenticationInput": ["", true],
  "TslServicePolicyInput": ["Clone, Debug, Eq, PartialEq", false],
};

const adapters = {
  "SingleRelyingParty": ["DomainReference", "Box<WalletRelyingParty>"],
  "RelyingParty": ["DomainReference", "WalletRelyingParty"],
  "BoundedText": ["DomainReference", "BoundedText"],
  "DeviceResponse": [".identity.credential.mdoc.legacy.v1.MdocDeviceResponse", "MdocDeviceResponse"],
  "VerifiedMdoc": ["DomainReference", "VerifiedMdoc"],
  "SignedCompletion": ["DomainReference", "Box<QualifiedSignatureProviderCompletion>"],
  "RejectionReasons": ["DomainReference", "Vec<reallyme_vp_policy::VpPolicyError>"],
  "ClaimsCommandOutcome": ["DomainReference", "ClaimsCommandOutcome"],
  "ClaimsCommandIssue": ["DomainReference", "ClaimsCommandIssue"],
  "ClaimValue": ["DomainReference", "ClaimValue"],
  "ClaimSensitivityClassification": ["DomainReference", "ClaimSensitivityClassification"],
  "LocalizedClaimDisplay": ["DomainReference", "LocalizedClaimDisplay"],
  "CredentialCheckName": ["DomainReference", "CredentialCheckName"],
  "CredentialCheckOutcome": ["DomainReference", "CredentialCheckOutcome"],
  "CredentialCheckSeverity": ["DomainReference", "CredentialCheckSeverity"],
  "CredentialCheckCode": ["DomainReference", "CredentialCheckCode"],
  "CredentialDecision": ["DomainReference", "CredentialDecision"],
  "CredentialStatusValue": ["DomainReference", "CredentialStatusValue"],
  "CredentialEnvelope": [".identity.credential.v1.CredentialEnvelope", "CredentialEnvelope"],
  "SubjectPrivateBundle": [".identity.credential.v1.SubjectPrivateBundle", "SubjectPrivateBundle"],
  "CredentialProofBinding": ["DomainReference", "CredentialProofBinding"],
  "Digest": ["bytes", "[u8; 32]"],
  "BorrowedJwk": ["DomainReference", "&'a Jwk"],
  "BorrowedBytes": ["bytes", "&'a [u8]"],
  "BorrowedText": ["string", "&'a str"],
  "DereferencedResource": ["DomainReference", "DereferencedResource"],
  "SingleDomainValidationError": ["DomainReference", "SingleDomainValidationError"],
  "DIDDocument": [".meid.did.v1.DIDDocument", "DIDDocument"],
  "DidResolutionMetadata": ["DomainReference", "DidResolutionMetadata"],
  "DidDocumentMetadata": ["DomainReference", "DidDocumentMetadata"],
  "DidValidationIssue": ["DomainReference", "DidValidationIssue"],
  "KeySet": ["DomainReference", "KeySet"],
  "JsonVerificationMethod": ["DomainReference", "JsonVerificationMethod"],
  "BorrowedDocument": ["DomainReference", "&'a DIDDocument"],
  "RotationMap": ["DomainReference", "HashMap<String, bool>"],
  "ServiceList": ["DomainReference", "Vec<Service>"],
  "DomainVerificationList": ["DomainReference", "Vec<reallyme_did_types::DomainVerification>"],
  "UpdateRelationships": ["DomainReference", "UpdateRelationships"],
  "UpdateMetadata": ["DomainReference", "UpdateMetadata"],
  "CborValue": ["DomainReference", "CborValue"],
  "CanonicalCbor": ["DomainReference", "reallyme_codec::cbor::CborValue"],
  "DidEbsiDereferenceKind": ["DomainReference", "DidEbsiDereferenceKind"],
  "GuardedBytes": ["bytes", "GuardedBytes"],
  "DidEbsiDocument": ["DomainReference", "DidEbsiDocument"],
  "DidWebDereferenceKind": ["DomainReference", "DidWebDereferenceKind"],
  "DidWebDocument": ["DomainReference", "DidWebDocument"],
  "DidWebHostingReceipt": ["DomainReference", "DidWebHostingReceipt"],
  "DidWebMediaType": ["DomainReference", "DidWebMediaType"],
  "Octet": ["uint32", "u8"],
  "BorrowedSigner": ["DomainReference", "&'a dyn Signer"],
  "SliceOfBorrowedStrings": ["string", "&'a [&'a str]"],
  "SdJwtProcessingPolicy": ["DomainReference", "SdJwtProcessingPolicy"],
  "BorrowedKeyBinding": ["DomainReference", "KeyBindingVerificationOptions<'a>"],
  "PresentationCheckName": ["DomainReference", "PresentationCheckName"],
  "PresentationCheckOutcome": ["DomainReference", "PresentationCheckOutcome"],
  "PresentationCheckSeverity": ["DomainReference", "PresentationCheckSeverity"],
  "PresentationCheckCode": ["DomainReference", "PresentationCheckCode"],
  "PresentationDecision": ["DomainReference", "PresentationDecision"],
  "PresentationDisclosureFact": ["DomainReference", "PresentationDisclosureFact"],
  "PresentationCommandIssue": ["DomainReference", "PresentationCommandIssue"],
  "TokenStatusListProfile": ["DomainReference", "TokenStatusListProfile"],
  "TokenStatusListPayload": ["DomainReference", "TokenStatusListPayload"],
  "RsaPssHashAlgorithm": ["DomainReference", "RsaPssHashAlgorithm"],
  "RsaPssMaskGenerationAlgorithm": ["DomainReference", "RsaPssMaskGenerationAlgorithm"],
  "aClaimsRegistry": ["DomainReference", "&'a ClaimsRegistry"],
  "aClaimValue": ["DomainReference", "&'a ClaimValue"],
  "PublicKeyRef": ["DomainReference", "PublicKeyRef"],
  "Signature": ["DomainReference", "Signature"],
  "CommitmentLimits": ["DomainReference", "CommitmentLimits"],
  "DomainTags": ["DomainReference", "DomainTags"],
  "aCredentialEnvelope": ["DomainReference", "&'a CredentialEnvelope"],
  "aSubjectPrivateBundle": ["DomainReference", "&'a SubjectPrivateBundle"],
  "adynCredentialIssuerVerifier": ["DomainReference", "&'a dyn CredentialIssuerVerifier"],
  "aStatusList": ["DomainReference", "&'a StatusList"],
  "adynCredentialStatusListVerifier": ["DomainReference", "&'a dyn CredentialStatusListVerifier"],
  "CredentialValidationPolicy": ["DomainReference", "CredentialValidationPolicy"],
  "CredentialKind": ["DomainReference", "CredentialKind"],
  "AssuranceLevel": ["DomainReference", "AssuranceLevel"],
  "IssuerIdentifier": ["DomainReference", "IssuerIdentifier"],
  "CredentialStatus": ["DomainReference", "CredentialStatus"],
  "CredentialSubject": ["DomainReference", "CredentialSubject"],
  "QeaaCompliance": ["DomainReference", "QeaaCompliance"],
  "adynStatusChecker": ["DomainReference", "&'a dyn StatusChecker"],
  "aX509Certificate": ["DomainReference", "&'a X509Certificate"],
  "CompositeRevocationPolicy": ["DomainReference", "CompositeRevocationPolicy"],
  "adynOcspStatusChecker": ["DomainReference", "&'a dyn OcspStatusChecker"],
  "envelopesjwkJwk": ["DomainReference", "envelopes_jwk::Jwk"],
  "identityvcietfsdjwtIetfSdJwtJwtType": ["DomainReference", "identity_vc_ietf_sd_jwt::IetfSdJwtJwtType"],
  "usize": ["DomainReference", "usize"],
  "reallymesdjwtSdJwtVcTypeClaims": ["DomainReference", "reallyme_sd_jwt::SdJwtVcTypeClaims"],
  "ProtectedJwk": ["DomainReference", "ProtectedJwk"],
  "IetfSdJwtTokenStatusListReference": ["DomainReference", "IetfSdJwtTokenStatusListReference"],
  "MeProfileMerkleBinding": ["DomainReference", "MeProfileMerkleBinding"],
  "LegacyClaimObject": ["DomainReference", "reallyme_ssi_proto::generated::legacy_json::LegacyJsonObject"],
  "IetfSdJwtHashAlgorithm": ["DomainReference", "IetfSdJwtHashAlgorithm"],
  "IetfSdJwtJwtType": ["DomainReference", "IetfSdJwtJwtType"],
  "SdJwtDisclosure": ["DomainReference", "SdJwtDisclosure"],
  "SelectiveDisclosureStrategy": ["DomainReference", "SelectiveDisclosureStrategy"],
  "DecoyPolicy": ["DomainReference", "DecoyPolicy"],
  "ContactPayloadKind": ["DomainReference", "ContactPayloadKind"],
  "aPresentation": ["DomainReference", "&'a Presentation"],
  "StatusContexta": ["DomainReference", "StatusContext<'a>"],
  "ExpectedKbJwtBindinga": ["DomainReference", "ExpectedKbJwtBinding<'a>"],
  "DidProfile": ["DomainReference", "DidProfile"],
  "VecString": ["DomainReference", "Vec<String>"],
  "VecreallymedidcoreServiceInput": ["DomainReference", "Vec<reallyme_did_core::ServiceInput>"],
  "VecreallymedidcoreDomainVerificationInput": ["DomainReference", "Vec<reallyme_did_core::DomainVerificationInput>"],
  "VecStringAlgorithm": ["DomainReference", "Vec<(String, Algorithm)>"],
  "VecDomainVerification": ["DomainReference", "Vec<DomainVerification>"],
  "DomainVerificationPreset": ["DomainReference", "DomainVerificationPreset"],
  "u16": ["DomainReference", "u16"],
  "DisclosureMode": ["DomainReference", "DisclosureMode"],
  "PredicateOperand": ["DomainReference", "PredicateOperand"],
  "DataIntegrityCryptosuite": ["DomainReference", "DataIntegrityCryptosuite"],
  "ValidityInfo": ["DomainReference", "ValidityInfo"],
  "MdocStatus": ["DomainReference", "MdocStatus"],
  "DeviceKeyAuthorizations": ["DomainReference", "DeviceKeyAuthorizations"],
  "MdocIssuerSignedDocument": ["DomainReference", "MdocIssuerSignedDocument"],
  "VecIssuerNamespaceSelection": ["DomainReference", "Vec<IssuerNamespaceSelection>"],
  "EnvelopeFormat": ["DomainReference", "EnvelopeFormat"],
  "CredentialProfile": ["DomainReference", "CredentialProfile"],
  "SdJwtIssuancePolicy": ["DomainReference", "SdJwtIssuancePolicy"],
  "ProtocolProfile": ["DomainReference", "ProtocolProfile"],
  "RegistryPayloadShape": ["DomainReference", "RegistryPayloadShape"],
  "aValidatedJwks": ["DomainReference", "&'a ValidatedJwks"],
  "OffsetDateTime": ["DomainReference", "OffsetDateTime"],
  "RegistryIntendedUseQuerya": ["DomainReference", "RegistryIntendedUseQuery<'a>"],
  "aRegistrationCertificateJadesPolicy": ["DomainReference", "&'a RegistrationCertificateJadesPolicy"],
  "SliceOfaRegistrationCertificateCoseAlgorithm": ["DomainReference", "&'a [RegistrationCertificateCoseAlgorithm]"],
  "cratePredicateOperand": ["DomainReference", "crate::PredicateOperand"],
  "CryptoContext": ["DomainReference", "CryptoContext"],
  "QeaaContexta": ["DomainReference", "QeaaContext<'a>"],
  "ZeroizingString": ["DomainReference", "Zeroizing<String>"],
  "X509Certificate": ["DomainReference", "X509Certificate"],
  "X509Policy": ["DomainReference", "X509Policy"],
  "ChainLinkPolicy": ["DomainReference", "ChainLinkPolicy"],
  "TrustEvaluationContext": ["DomainReference", "TrustEvaluationContext"],
  "DirectTrustEntry": ["DomainReference", "DirectTrustEntry"],
  "SliceOfaX509Certificate": ["DomainReference", "&'a [X509Certificate]"],
  "aTrustConfig": ["DomainReference", "&'a TrustConfig"],
  "aJadesPolicy": ["DomainReference", "&'a JadesPolicy"],
  "TslServiceType": ["DomainReference", "TslServiceType"],
  "TslServiceStatus": ["DomainReference", "TslServiceStatus"],
  "TslCertificateBinding": ["DomainReference", "TslCertificateBinding"],
};

const existing = {
  "GoogleWalletObject": "identity.delivery.web.legacy.v1.LegacyGoogleWalletObject",
  "Header": "identity.delivery.web.legacy.v1.LegacyGoogleWalletHeader",
  "TextModule": "identity.delivery.web.legacy.v1.LegacyGoogleWalletTextModule",
  "VcJwtPayload": "identity.credential.legacy.v1.LegacyVcJwtPayload",
  "SiopIdTokenClaims": "identity.delivery.siop.legacy.v1.LegacySiopIdTokenClaims",
  "MdocDeviceResponse": "identity.credential.mdoc.legacy.v1.MdocDeviceResponse",
  "AttestationPopHeader": "identity.oauth.legacy.v1.LegacyAttestationPopHeader",
  "AttestationPopClaims": "identity.oauth.legacy.v1.LegacyAttestationPopClaims",
  "DpopHeader": "identity.oauth.legacy.v1.LegacyDpopHeader",
  "DpopClaims": "identity.oauth.legacy.v1.LegacyDpopClaims",
  "AdditionalAuthorizationParameters": "identity.oauth.legacy.v1.LegacyAdditionalAuthorizationParameters",
  "TokenStatusListPayload": "identity.status.legacy.v1.LegacyTokenStatusListPayload",
};

const sdkDocs = {
  "GoogleWalletObject": " Minimal Google Wallet object model (Generic-style).\n\n This is intentionally small and stable.\n Extend with additional fields as more Google Wallet capabilities are supported.",
  "GoogleWalletObject.id": " Google Wallet object identifier.",
  "GoogleWalletObject.class_id": " Google Wallet class identifier.",
  "GoogleWalletObject.state": " Wallet object lifecycle state.",
  "GoogleWalletObject.header": " Object header shown by wallet surfaces.",
  "GoogleWalletObject.text_modules": " Optional text modules attached to the object.",
  "Header": " Minimal Google Wallet object model (Generic-style).\n\n This is intentionally small and stable.\n Extend with additional fields as more Google Wallet capabilities are supported.\n struct GoogleWalletObject {\n /// Google Wallet object identifier.\n pub id: String,\n /// Google Wallet class identifier.\n pub class_id: String,\n /// Wallet object lifecycle state.\n pub state: String,\n\n /// Object header shown by wallet surfaces.\n pub header: Header,\n\n /// Optional text modules attached to the object.\n pub text_modules: Vec<TextModule>,\n\n\nl fmt::Debug for GoogleWalletObject {\n fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {\n     formatter.write_str(\"GoogleWalletObject([REDACTED])\")\n }\n\n\nl Zeroize for GoogleWalletObject {\n fn zeroize(&mut self) {\n     self.id.zeroize();\n     self.class_id.zeroize();\n     self.state.zeroize();\n     self.header.zeroize();\n     for module in &mut self.text_modules {\n         module.zeroize();\n     }\n     self.text_modules.clear();\n }\n\n\nl Drop for GoogleWalletObject {\n fn drop(&mut self) {\n     self.zeroize();\n }\n\n\nl ZeroizeOnDrop for GoogleWalletObject {}\n\n Header text shown for a Google Wallet object.",
  "Header.title": " Primary title.",
  "Header.subtitle": " Optional subtitle.",
  "TextModule": " Minimal Google Wallet object model (Generic-style).\n\n This is intentionally small and stable.\n Extend with additional fields as more Google Wallet capabilities are supported.\n struct GoogleWalletObject {\n /// Google Wallet object identifier.\n pub id: String,\n /// Google Wallet class identifier.\n pub class_id: String,\n /// Wallet object lifecycle state.\n pub state: String,\n\n /// Object header shown by wallet surfaces.\n pub header: Header,\n\n /// Optional text modules attached to the object.\n pub text_modules: Vec<TextModule>,\n\n\nl fmt::Debug for GoogleWalletObject {\n fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {\n     formatter.write_str(\"GoogleWalletObject([REDACTED])\")\n }\n\n\nl Zeroize for GoogleWalletObject {\n fn zeroize(&mut self) {\n     self.id.zeroize();\n     self.class_id.zeroize();\n     self.state.zeroize();\n     self.header.zeroize();\n     for module in &mut self.text_modules {\n         module.zeroize();\n     }\n     self.text_modules.clear();\n }\n\n\nl Drop for GoogleWalletObject {\n fn drop(&mut self) {\n     self.zeroize();\n }\n\n\nl ZeroizeOnDrop for GoogleWalletObject {}\n\n Header text shown for a Google Wallet object.\n struct Header {\n /// Primary title.\n pub title: String,\n /// Optional subtitle.\n pub subtitle: Option<String>,\n\n\nl fmt::Debug for Header {\n fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {\n     formatter.write_str(\"Header([REDACTED])\")\n }\n\n\nl Zeroize for Header {\n fn zeroize(&mut self) {\n     self.title.zeroize();\n     self.subtitle.zeroize();\n }\n\n\nl Drop for Header {\n fn drop(&mut self) {\n     self.zeroize();\n }\n\n\nl ZeroizeOnDrop for Header {}\n\n Text module attached to a Google Wallet object.",
  "TextModule.id": " Module identifier.",
  "TextModule.header": " Module heading.",
  "TextModule.body": " Module body text.",
  "VcJwtPayload": " VC-JWT payload.\n\n Registered JWT claims identify the parties and validity interval. The\n credential is carried as canonical CBOR bytes, with optional protobuf bytes\n for dual-format transport. Subject claim values remain protected by the\n credential's Merkle commitment and are not copied into this payload.\n\n This compatibility type supports construction through public fields.\n Verification returns [`GuardedVcJwtClaims`], whose fields wipe automatically.",
  "VcJwtPayload.iss": " Issuer identifier carried by `iss`.",
  "VcJwtPayload.sub": " Subject identifier carried by `sub`.",
  "VcJwtPayload.nbf": " Earliest accepted time from the registered `nbf` claim.",
  "VcJwtPayload.exp": " Expiration time from the registered `exp` claim.",
  "VcJwtPayload.iat": " Issuance time from the registered `iat` claim.",
  "VcJwtPayload.jti": " Optional JWT identifier carried by `jti`.",
  "VcJwtPayload.vc_se": " Base64url-encoded canonical CBOR signed-envelope wrapper.",
  "VcJwtPayload.vc_proto": " Optional base64url-encoded protobuf representation.",
  "SiopIdTokenClaims": " Minimal typed JWT claims for SIOP id_token verification.\n\n Only fields enforced by verifier logic are modeled.",
  "SiopIdTokenClaims.iss": " Issuer identifier from the SIOP ID token.",
  "SiopIdTokenClaims.sub": " Subject identifier from the SIOP ID token.",
  "SiopIdTokenClaims.aud": " Audience values accepted by the ID token verifier.",
  "SiopIdTokenClaims.azp": " Authorized party. Required when `aud` contains multiple values.",
  "SiopIdTokenClaims.nonce": " Nonce value that must match the originating request.",
  "SiopIdTokenClaims.iat": " Issued-at timestamp in Unix seconds.",
  "SiopIdTokenClaims.exp": " Expiration timestamp in Unix seconds.",
  "SiopIdTokenClaims.sub_jwk": " Public JWK of the self-issued subject (SIOPv2 `sub_jwk`).\n\n Required when `sub` uses the JWK thumbprint subject syntax type and\n rejected for DID subjects.",
  "MdocDeviceResponse": " ISO 18013-5 DeviceResponse.",
  "MdocDeviceResponse.version": " DeviceResponse version.",
  "MdocDeviceResponse.documents": " Documents presented by the device.",
  "MdocDeviceResponse.status": " Required DeviceResponse status. A successful response uses status `0`.",
  "AttestationPopHeader": " Client Attestation PoP JWT header.",
  "AttestationPopHeader.typ": " JOSE type.",
  "AttestationPopHeader.alg": " JOSE algorithm.",
  "AttestationPopClaims": " Client Attestation PoP JWT claims.",
  "AttestationPopClaims.aud": " Audience, normally the RFC 8414 Authorization Server issuer identifier.",
  "AttestationPopClaims.jti": " Unique replay-prevention identifier.",
  "AttestationPopClaims.iat": " Issued-at Unix timestamp.",
  "AttestationPopClaims.challenge": " Optional server-provided challenge.",
  "DpopHeader": " DPoP proof header.",
  "DpopHeader.typ": " JOSE type.",
  "DpopHeader.alg": " JOSE signing algorithm.",
  "DpopHeader.jwk": " Public JWK for the proof key.",
  "DpopClaims": " DPoP proof claims.",
  "DpopClaims.jti": " Unique proof identifier.",
  "DpopClaims.htm": " HTTP method.",
  "DpopClaims.htu": " HTTP target URI without query or fragment.",
  "DpopClaims.iat": " Issued-at Unix timestamp.",
  "DpopClaims.ath": " Access-token hash.",
  "DpopClaims.nonce": " DPoP nonce.",
  "AdditionalAuthorizationParameters": " Authorization request extensions that are not owned by the OAuth or\n OpenID4VCI request builder.\n\n The collection deliberately keeps protocol-owned parameter names out of\n the extension path. Otherwise a caller could create duplicate form keys\n whose interpretation varies between authorization servers.",
  "TokenStatusListPayload": " JSON representation of the `status_list` claim.",
  "TokenStatusListPayload.bits": " Bits allocated to each status value.",
  "TokenStatusListPayload.lst": " Base64url-without-padding encoded ZLIB-compressed status bytes.",
  "TokenStatusListPayload.aggregation_uri": " Optional URI of a Status List Aggregation document.",
};

const primitives = { TYPE_STRING: "String", TYPE_BYTES: "Vec<u8>", TYPE_BOOL: "bool",
  TYPE_INT64: "i64", TYPE_UINT64: "u64", TYPE_UINT32: "u32" };
const packageName = "identity.native.v1.";
const adapterKey = "[" + packageName + "native_adapter]";
const privateKey = "[" + packageName + "private_field]";

function requireContract(valid) {
  if (!valid) throw new TypeError("Invalid native result binding");
}

function memberType(owner, field, alternative = false) {
  const repeated = field.label === "LABEL_REPEATED";
  requireContract((repeated || field.label === "LABEL_OPTIONAL") &&
    (field.oneofIndex === undefined || field.proto3Optional || alternative));
  const adapter = field.options?.[adapterKey];
  let type = primitives[field.type];
  if (adapter) {
    requireContract(Object.hasOwn(adapters, adapter));
    const [kind, target] = adapters[adapter];
    const expected = kind === "DomainReference" ? "." + packageName + kind : kind;
    requireContract((field.typeName ?? field.type.slice(5).toLowerCase()) === expected);
    if (adapter === "SliceOfBorrowedStrings") {
      requireContract(repeated);
      return target;
    }
    type = target;
  } else if (field.typeName) {
    const ref = field.typeName;
    if (ref === ".identity.oauth.legacy.v1.LegacyAdditionalAuthorizationParameters.ParametersEntry") {
      requireContract(repeated && owner === "AdditionalAuthorizationParameters");
      return "BTreeMap<String, String>";
    }
    if (ref === ".identity.delivery.siop.legacy.v1.LegacySiopSubjectJwk") type = "Option<SiopSubjectJwk>";
    else if (ref === ".identity.json.legacy.v1.LegacyJsonValue") {
      type = "reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue";
    }
    else if (ref === ".identity.credential.mdoc.legacy.v1.MdocDeviceDocument") type = "MdocDeviceDocument";
    else if (ref === "." + existing.Header) type = "Header";
    else if (ref === "." + existing.TextModule) type = "TextModule";
    else {
      type = ref.slice(packageName.length + 1);
      requireContract(ref === "." + packageName + type && Object.hasOwn(traits, type));
    }
  } else if (owner === "TokenStatusListPayload" && field.name === "bits") {
    requireContract(type === "u32");
    type = "u8";
  }
  requireContract(type);
  if (repeated) return "Vec<" + type + ">";
  return field.proto3Optional ? "Option<" + type + ">" : type;
}

export function resultGroups(messages, docs) {
  const outputs = new Map();
  for (const [path, names] of Object.entries(groups)) {
    const bodies = names.map((name) => {
      const message = messages.get(existing[name] ?? packageName + name);
      requireContract(message?.field?.length);
      const [derive, borrowed] = traits[name];
      const lines = docs(sdkDocs[name] ?? message.comment);
      if (derive) lines.push("#[derive(" + derive + ")]");
      if (name === "JwtIssuerConfig") lines.push('#[cfg(feature = "jwt")]');
      if (name === "IetfSdJwtIssuerConfig") lines.push('#[cfg(feature = "ietf-sd-jwt")]');
      if (name === "MdocIssueConfig") lines.push("#[zeroize(drop)]");
      if (message.oneofDecl?.length === 1 && message.oneofDecl[0].name === "value") {
        if (name === "RegistryPayload") lines.push("#[non_exhaustive]");
        lines.push("pub enum " + name + " {");
        for (const field of message.field) {
          requireContract(field.oneofIndex === 0 && !field.proto3Optional &&
            field.label === "LABEL_OPTIONAL" && /^[a-z][a-z_]*$/u.test(field.name));
          lines.push(...docs(field.comment));
          const variant = field.name.split("_").map((part) => part[0].toUpperCase() + part.slice(1)).join("");
          if (field.typeName === ".google.protobuf.Empty") {
            lines.push(variant + ",");
          } else if (field.typeName === "." + packageName + "RelyingPartyPage" ||
                     field.typeName === "." + packageName + "IntendedUseDecision") {
            const record = messages.get(field.typeName.slice(1));
            requireContract(record?.field?.length);
            lines.push(variant + " {");
            for (const member of record.field) {
              lines.push(...docs(member.comment), member.name + ": " + memberType(name, member) + ",");
            }
            lines.push("},");
          } else {
            lines.push(variant + "(" + memberType(name, field, true) + "),");
          }
        }
        lines.push("}");
        return lines.join("\n");
      }
      const localName = name === "PresentationDerivationInput" ? "DerivationInput" : name;
      lines.push("pub struct " + localName + (borrowed ? "<'a>" : "") + " {");
      for (const f of message.field) {
        requireContract(/^[a-z][a-z_0-9]*$/u.test(f.name));
        lines.push(...docs(sdkDocs[name + "." + f.name] ?? f.comment));
        if (name === "TokenStatusListClaims" && f.name === "profile") lines.push("#[zeroize(skip)]");
        const hidden = f.options?.[privateKey] || name === "AdditionalAuthorizationParameters";
        lines.push((hidden ? "" : "pub ") + f.name + ": " + memberType(name, f) + ",");
      }
      lines.push("}");
      if (["ClaimsNormalizeResult", "ClaimsMapResult", "ClaimsRedactResult"].includes(name)) {
        // Hide even the number of claims and the shape of the root value.
        requireContract(message.field.length === 1 && memberType(name, message.field[0]) === "ClaimValue");
        lines.push("impl core::fmt::Debug for " + name + " {",
          "fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {",
          'f.write_str("' + name + '(<redacted>)")', "}", "}");
      }
      return lines.join("\n");
    });
    outputs.set(path + "_result", bodies);
  }
  return outputs;
}
