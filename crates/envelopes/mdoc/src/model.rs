// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;
use zeroize::Zeroize;

use crate::mso_status::MdocStatus;

include!("generated/model_symbols_api.rs");

/// Inclusive ISO 18013-5 bound for issuer-item and valueDigests identifiers.
#[cfg(feature = "mdoc-crypto")]
pub(crate) const MAX_ISO_DIGEST_ID: u64 = 0x7fff_ffff;

include!("generated/model_evidence_api.rs");

include!("generated/model_methods_api.rs");

impl IssuerSignedItemBytes {
    fn new_tag24_impl(item_bytes_cbor: Vec<u8>) -> Self {
        Self {
            tag: ENCODED_CBOR_DATA_ITEM_TAG,
            bstr: item_bytes_cbor,
            received_cbor: None,
        }
    }

    fn from_received_cbor_impl(bytes: &[u8]) -> Result<Self, crate::MdocEnvelopeError> {
        crate::received_cbor::decode_item(bytes)
    }

    fn received_cbor_impl(&self) -> Option<&[u8]> {
        self.received_cbor.as_deref()
    }

    pub(crate) fn with_received(bstr: Vec<u8>, received: Vec<u8>) -> Self {
        Self {
            tag: ENCODED_CBOR_DATA_ITEM_TAG,
            bstr,
            received_cbor: Some(received),
        }
    }

    fn encoded_cbor_impl(&self) -> Result<zeroize::Zeroizing<Vec<u8>>, crate::MdocEnvelopeError> {
        crate::received_cbor::encode_item(self)
    }
}

include!("generated/model_models_api.rs");

impl Zeroize for DeviceKeyAuthorizations {
    fn zeroize(&mut self) {
        self.name_spaces.zeroize();
        for (mut namespace, mut elements) in std::mem::take(&mut self.data_elements) {
            namespace.zeroize();
            elements.zeroize();
        }
    }
}

impl Drop for DeviceKeyAuthorizations {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Drop for MobileSecurityObject {
    fn drop(&mut self) {
        self.version.zeroize();
        self.digest_algorithm.zeroize();
        self.doc_type.zeroize();
        self.validity_info.zeroize();
        self.device_key_info.device_key_cose_key_cbor.zeroize();
        zeroize_value_digests(&mut self.value_digests);
        self.status.zeroize();
    }
}

impl Drop for IssuerSigned {
    fn drop(&mut self) {
        if let Some(name_spaces) = &mut self.name_spaces {
            zeroize_issuer_namespaces(name_spaces);
        }
        self.issuer_auth.zeroize();
    }
}

impl Drop for MdocIssuerSignedDocument {
    fn drop(&mut self) {
        self.doc_type.zeroize();
    }
}

include!("generated/model_result_api.rs");

impl Drop for MdocDeviceResponse {
    fn drop(&mut self) {
        self.version.zeroize();
    }
}

impl Drop for MdocDeviceDocument {
    fn drop(&mut self) {
        self.doc_type.zeroize();
    }
}

fn zeroize_issuer_namespaces(namespaces: &mut IssuerNameSpaces) {
    while let Some((mut namespace, mut items)) = namespaces.pop_first() {
        namespace.zeroize();
        for item in &mut items {
            item.tag.zeroize();
            item.bstr.zeroize();
        }
        items.zeroize();
    }
}

pub(crate) fn zeroize_value_digests(value_digests: &mut ValueDigests) {
    while let Some((mut namespace, mut digest_map)) = value_digests.pop_first() {
        namespace.zeroize();
        while let Some((_digest_id, mut digest)) = digest_map.pop_first() {
            digest.zeroize();
        }
    }
}
