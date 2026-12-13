// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

pub use reallyme_ssi_proto::generated::proto::identity::credential::v1::{
    MdocDeviceAuthenticationProfile, MdocDeviceAuthenticationVerificationInput,
    MdocPassportIssuerProfile,
};
pub use reallyme_ssi_proto::generated::proto::identity::credential::v1::mdoc_device_authentication_verification_input::Authentication as MdocDeviceAuthenticationEvidence;
pub use validation_profile::MdocValidationProfile;
#[cfg(feature = "mdoc-crypto")]
pub use cbor::decode_issuer_signed_item;
pub use data_element::{decode_mdoc_data_element_json, MdocDataElementJson};
pub use decode_issuer_signed::decode_mdoc_issuer_signed_cbor;
#[cfg(feature = "mdoc-crypto")]
pub use device_auth::{
    build_device_authentication_cbor, device_public_key_from_cose_key_cbor, validate_device_auth,
    verify_exact_device_authentication, verify_exact_device_authentication_with_mac_key,
    CoseDeviceAuthSigner, DeviceAuthSigner, DeviceAuthenticationInput,
    DeviceAuthenticationValidationInput, DEVICE_AUTHENTICATION_CONTEXT,
};
pub use encode_issuer_signed::encode_mdoc_issuer_signed_cbor;
pub use error::{MdocEnvelopeError, MdocInvalidInputReason};
#[cfg(feature = "mdoc-crypto")]
pub use iso23220::iso23220_relationship_element;
pub use iso23220::{
    parse_iso23220_relationship_value, Iso23220RelationshipKind, Iso23220RelationshipValue,
    ISO_23220_NAMESPACE,
};
#[cfg(feature = "mdoc-crypto")]
pub use issue::{build_mso_mdoc, issue_mdoc, IssuedMdoc, MdocElement, MdocIssueConfig};
#[cfg(feature = "mdoc-crypto")]
pub use issuer_auth::{
    validate_issuer_auth, validate_ml_dsa_x5chain_issuer_auth, validate_x5chain_issuer_auth,
    validate_x5chain_issuer_auth_with_policy,
    validate_x5chain_issuer_auth_with_profile, CoseIssuerAuthSigner, CoseX5ChainIssuerAuthSigner,
    IssuerAuthSigner, MdocCertificatePathValidation, MdocIssuerAuthenticationPolicy,
    MdocIssuerAuthenticationReceipt, MdocIssuerAuthenticationSuite,
    MdocIssuerCertificatePathValidation, MdocMlDsa87IssuerCertificatePathValidation,
    ValidatedX5ChainIssuerAuth,
};
pub use model::{
    DeviceKeyAuthorizations, DeviceKeyInfo, IssuerNameSpaces, IssuerSigned, IssuerSignedItem,
    IssuerSignedItemBytes, MdocDeviceDocument, MdocDeviceResponse, MdocDeviceSigned,
    MdocIssuerSignedDocument, MobileSecurityObject, ValidityInfo, ValueDigests, DIGEST_ALG_SHA256,
    DIGEST_ALG_SHA384, DIGEST_ALG_SHA512, ENCODED_CBOR_DATA_ITEM_TAG, MAX_MDOC_CBOR_ARRAY_ITEMS,
    MAX_MDOC_CBOR_DEPTH, MAX_MDOC_CBOR_INPUT_BYTES, MAX_MDOC_CBOR_ITEMS, MAX_MDOC_CBOR_MAP_ENTRIES,
    MAX_MDOC_DEVICE_RESPONSE_DOCUMENTS, MAX_MDOC_ELEMENTS_PER_NAMESPACE,
    MAX_MDOC_ELEMENT_VALUE_BYTES, MAX_MDOC_IDENTIFIER_BYTES, MAX_MDOC_ISSUER_ELEMENTS,
    MAX_MDOC_ITEM_RANDOM_BYTES, MAX_MDOC_KEY_INFO_BYTES, MAX_MDOC_NAMESPACES,
    MAX_MDOC_TOTAL_ELEMENT_VALUE_BYTES, MIN_MDOC_ITEM_RANDOM_BYTES, MSO_VERSION, SHA256_DIGEST_LEN,
};
pub use mso_status::{
    MdocIdentifierList, MdocStatus, MdocStatusExtension, MdocStatusList,
    MAX_MDOC_STATUS_CERTIFICATE_BYTES, MAX_MDOC_STATUS_EXTENSIONS,
    MAX_MDOC_STATUS_EXTENSION_NAME_BYTES, MAX_MDOC_STATUS_EXTENSION_VALUE_BYTES,
    MAX_MDOC_STATUS_IDENTIFIER_BYTES, MAX_MDOC_STATUS_URI_BYTES,
};
#[cfg(feature = "mdoc-crypto")]
pub use present::{
    build_mdoc_device_response_cbor, present_mdoc, BuildMdocDeviceResponseInput,
    IssuerNamespaceSelection,
};
pub use present::{
    decode_mdoc_device_response_cbor, empty_device_name_spaces_cbor,
    encode_mdoc_device_response_cbor, DEVICE_RESPONSE_STATUS_OK, DEVICE_RESPONSE_VERSION,
};
#[cfg(feature = "mdoc-crypto")]
pub use verify::{
    verify_issuer_signed_mdoc, verify_issuer_signed_mdoc_receipt_with_x5chain,
    verify_issuer_signed_mdoc_with_ml_dsa, verify_issuer_signed_mdoc_with_profile, verify_issuer_signed_mdoc_with_x5chain,
    verify_issuer_signed_mdoc_with_x5chain_and_profile,
    verify_issuer_signed_mdoc_with_x5chain_policy, verify_mdoc, verify_mdoc_device_response,
    verify_mdoc_device_response_with_profile, verify_mdoc_device_response_with_x5chain,
    verify_mdoc_device_response_with_x5chain_and_profile, verify_mdoc_device_response_with_ml_dsa,
    verify_mdoc_device_response_with_ml_dsa_87, VerifiedMdoc, VerifiedMdocDeviceResponse,
};
