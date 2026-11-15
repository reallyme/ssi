// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::cbor::decode_issuer_signed_item;
use crate::issue::{sha256, value_digest};
use crate::{
    IssuerNameSpaces, MdocEnvelopeError, MdocInvalidInputReason, ValueDigests,
    MAX_MDOC_ELEMENTS_PER_NAMESPACE, MAX_MDOC_NAMESPACES,
};
use std::collections::BTreeSet;

pub(crate) fn verify_value_digests(
    namespaces: &IssuerNameSpaces,
    value_digests: &ValueDigests,
    digest_algorithm: &str,
    profile: crate::MdocValidationProfile,
) -> Result<(), MdocEnvelopeError> {
    if namespaces.len() > MAX_MDOC_NAMESPACES {
        return Err(MdocEnvelopeError::InvalidInput(
            MdocInvalidInputReason::TooManyNamespaces,
        ));
    }

    for (namespace, items) in namespaces {
        if items.len() > MAX_MDOC_ELEMENTS_PER_NAMESPACE {
            return Err(MdocEnvelopeError::InvalidInput(
                MdocInvalidInputReason::TooManyElementsPerNamespace,
            ));
        }

        let Some(namespace_digests) = value_digests.get(namespace) else {
            return Err(MdocEnvelopeError::InvalidDigest);
        };

        let mut digest_ids = BTreeSet::new();
        let mut element_identifiers = BTreeSet::new();
        for tagged in items {
            let issuer_signed_item_bytes = tagged
                .encoded_cbor()
                .map_err(|_| MdocEnvelopeError::InvalidDigest)?;
            if profile == crate::MdocValidationProfile::Edition2Draft {
                use reallyme_codec::cbor::general::{validate_exact, Limits, Profile};
                let validated = validate_exact(
                    &issuer_signed_item_bytes,
                    Profile::preferred(),
                    Limits::default(),
                )
                .map_err(|_| MdocEnvelopeError::InvalidDigest)?;
                validated
                    .frame()
                    .tagged_bytes()
                    .and_then(|tagged| {
                        tagged.validate_embedded(Profile::preferred(), Limits::default())
                    })
                    .map_err(|_| MdocEnvelopeError::InvalidDigest)?;
            }
            let digest = value_digest(digest_algorithm, &issuer_signed_item_bytes)?;
            // A malformed disclosed item is indistinguishable from a digest
            // mismatch at this trust boundary and must not expose parser detail.
            let item =
                decode_issuer_signed_item(tagged).map_err(|_| MdocEnvelopeError::InvalidDigest)?;
            if !digest_ids.insert(item.digest_id) {
                return Err(MdocEnvelopeError::InvalidInput(
                    MdocInvalidInputReason::DuplicateDigestIdentifier,
                ));
            }
            // Retain only a fixed-size digest for duplicate detection so the
            // identifier is not copied into a non-zeroizing collection.
            let element_identifier_digest = sha256(item.element_identifier.as_bytes())?;
            if !element_identifiers.insert(element_identifier_digest) {
                return Err(MdocEnvelopeError::InvalidInput(
                    MdocInvalidInputReason::DuplicateElementIdentifier,
                ));
            }
            let Some(expected) = namespace_digests.get(&item.digest_id) else {
                return Err(MdocEnvelopeError::InvalidDigest);
            };

            if digest.as_slice() != expected.as_slice() {
                return Err(MdocEnvelopeError::InvalidDigest);
            }
        }
    }

    Ok(())
}
