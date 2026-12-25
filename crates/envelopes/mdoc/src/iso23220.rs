// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded ISO/IEC TS 23220-2 relationship attribute handling.
//!
//! Edition 2 clause 6.3.2.3 defines relationship values structurally as a
//! non-empty array of `PersonalData` maps. The accompanying table has a
//! conflicting text-array notation, so this boundary deliberately implements
//! the clause CDDL shape and rejects a bare array of text strings. It validates
//! structure only: individual PersonalData values remain governed by their
//! registered data-element definitions and extensions.

use std::collections::BTreeSet;

use crate::cbor::cbor_bytes_to_value;
#[cfg(feature = "mdoc-crypto")]
use crate::MdocElement;
use crate::{MdocEnvelopeError, MdocInvalidInputReason};
use ciborium::value::Value;
use zeroize::Zeroize;

include!("generated/iso23220_symbols_api.rs");

include!("generated/iso23220_models_api.rs");

include!("generated/iso23220_methods_api.rs");

impl Iso23220RelationshipKind {
    const fn identifier_impl(self) -> &'static str {
        match self {
            Self::Father => "father",
            Self::Mother => "mother",
            Self::Parent => "parent",
            Self::Son => "son",
            Self::Daughter => "daughter",
            Self::Child => "child",
            Self::Brother => "brother",
            Self::Sister => "sister",
            Self::Sibling => "sibling",
            Self::Spouse => "spouse",
            Self::FatherInLaw => "father_in_law",
            Self::MotherInLaw => "mother_in_law",
            Self::ParentInLaw => "parent_in_law",
            Self::SonInLaw => "son_in_law",
            Self::DaughterInLaw => "daughter_in_law",
            Self::ChildInLaw => "child_in_law",
            Self::ParentalAuthority => "parental_authority",
            Self::LegalRepresentative => "legal_representative",
            Self::Agent => "agent",
        }
    }
}

impl Iso23220RelationshipValue {
    fn as_cbor_impl(&self) -> &[u8] {
        &self.encoded_cbor
    }

    const fn relationship_count_impl(&self) -> usize {
        self.relationship_count
    }

    #[cfg(feature = "mdoc-crypto")]
    fn take_encoded_cbor(mut self) -> Vec<u8> {
        std::mem::take(&mut self.encoded_cbor)
    }
}

include!("generated/iso23220_operations_api.rs");

fn parse_iso23220_relationship_value_impl(
    encoded_cbor: &[u8],
) -> Result<Iso23220RelationshipValue, MdocEnvelopeError> {
    let value = cbor_bytes_to_value(encoded_cbor)?;
    let result = validate_relationship_value(&value);
    let relationship_count = result?;

    Ok(Iso23220RelationshipValue {
        encoded_cbor: encoded_cbor.to_vec(),
        relationship_count,
    })
}

#[cfg(feature = "mdoc-crypto")]
fn iso23220_relationship_element_impl(
    kind: Iso23220RelationshipKind,
    value: Iso23220RelationshipValue,
    random: Vec<u8>,
) -> Result<MdocElement, MdocEnvelopeError> {
    crate::validate_item_random::validate_issuance_item_random(&random)?;

    Ok(MdocElement {
        namespace: ISO_23220_NAMESPACE.to_owned(),
        element_identifier: kind.identifier().to_owned(),
        element_value_cbor: value.take_encoded_cbor(),
        random,
    })
}

fn validate_relationship_value(value: &Value) -> Result<usize, MdocEnvelopeError> {
    let Value::Array(relationships) = value else {
        return Err(malformed_relationship());
    };
    if relationships.is_empty() {
        return Err(malformed_relationship());
    }

    for relationship in relationships {
        let Value::Map(personal_data) = relationship else {
            return Err(malformed_relationship());
        };
        let mut identifiers = BTreeSet::new();
        for (identifier, _) in personal_data {
            let Value::Text(identifier) = identifier else {
                return Err(malformed_relationship());
            };
            if identifier.is_empty() {
                return Err(malformed_relationship());
            }
            if !identifiers.insert(identifier.as_str()) {
                return Err(MdocEnvelopeError::InvalidInput(
                    MdocInvalidInputReason::DuplicateIso23220PersonalDataIdentifier,
                ));
            }
        }
    }

    Ok(relationships.len())
}

fn malformed_relationship() -> MdocEnvelopeError {
    MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::MalformedIso23220Relationship)
}
