// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Freeze legacy Serde container kinds and ordinals as well as JSON text.

#![cfg(feature = "generated")]
#![allow(clippy::unwrap_used)]

use reallyme_ssi_proto::generated::{
    legacy_did_validation::DidValidationSeverity as Severity,
    legacy_disclosure_policy::LegacyAlgorithmJsonLabel as Algorithm,
    legacy_oauth::{CodeChallengeMethod, GrantType},
    legacy_registration::{ArtifactDigest, ProtocolProfile},
    legacy_token_status::TokenStatusBits,
    proto::identity::credential::v1::StatusPurpose,
};
use serde::{
    ser::{Impossible, SerializeTuple},
    Serialize, Serializer,
};

#[derive(Debug, Eq, PartialEq)]
enum Shape {
    Unit(&'static str, u32, &'static str),
    Tuple(usize),
    Digest(&'static str, usize),
}
#[derive(Debug, thiserror::Error)]
#[error("unexpected legacy serialization shape")]
enum ShapeError {
    Unexpected,
}
impl serde::ser::Error for ShapeError {
    fn custom<T: core::fmt::Display>(_: T) -> Self {
        Self::Unexpected
    }
}
struct Capture;
struct TupleCapture {
    expected: usize,
    count: usize,
}
impl SerializeTuple for TupleCapture {
    type Ok = Shape;
    type Error = ShapeError;
    fn serialize_element<T: Serialize + ?Sized>(&mut self, _: &T) -> Result<(), Self::Error> {
        self.count = self.count.checked_add(1).ok_or(ShapeError::Unexpected)?;
        Ok(())
    }
    fn end(self) -> Result<Shape, ShapeError> {
        if self.count != self.expected {
            return Err(ShapeError::Unexpected);
        }
        Ok(Shape::Tuple(self.count))
    }
}
impl Serializer for Capture {
    type Ok = Shape;
    type Error = ShapeError;
    type SerializeSeq = Impossible<Shape, ShapeError>;
    type SerializeTuple = TupleCapture;
    type SerializeTupleStruct = Impossible<Shape, ShapeError>;
    type SerializeTupleVariant = Impossible<Shape, ShapeError>;
    type SerializeMap = Impossible<Shape, ShapeError>;
    type SerializeStruct = Impossible<Shape, ShapeError>;
    type SerializeStructVariant = Impossible<Shape, ShapeError>;
    fn is_human_readable(&self) -> bool {
        false
    }
    fn serialize_unit_variant(
        self,
        name: &'static str,
        index: u32,
        variant: &'static str,
    ) -> Result<Shape, ShapeError> {
        Ok(Shape::Unit(name, index, variant))
    }
    fn serialize_tuple(self, len: usize) -> Result<TupleCapture, ShapeError> {
        Ok(TupleCapture {
            expected: len,
            count: 0,
        })
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        name: &'static str,
        value: &T,
    ) -> Result<Shape, ShapeError> {
        let Shape::Tuple(len) = value.serialize(self)? else {
            return Err(ShapeError::Unexpected);
        };
        Ok(Shape::Digest(name, len))
    }
    fn serialize_bool(self, _: bool) -> Result<Shape, ShapeError> {
        Err(ShapeError::Unexpected)
    }
    fn serialize_i8(self, _: i8) -> Result<Shape, ShapeError> {
        Err(ShapeError::Unexpected)
    }
    fn serialize_i16(self, _: i16) -> Result<Shape, ShapeError> {
        Err(ShapeError::Unexpected)
    }
    fn serialize_i32(self, _: i32) -> Result<Shape, ShapeError> {
        Err(ShapeError::Unexpected)
    }
    fn serialize_i64(self, _: i64) -> Result<Shape, ShapeError> {
        Err(ShapeError::Unexpected)
    }
    fn serialize_u8(self, _: u8) -> Result<Shape, ShapeError> {
        Err(ShapeError::Unexpected)
    }
    fn serialize_u16(self, _: u16) -> Result<Shape, ShapeError> {
        Err(ShapeError::Unexpected)
    }
    fn serialize_u32(self, _: u32) -> Result<Shape, ShapeError> {
        Err(ShapeError::Unexpected)
    }
    fn serialize_u64(self, _: u64) -> Result<Shape, ShapeError> {
        Err(ShapeError::Unexpected)
    }
    fn serialize_f32(self, _: f32) -> Result<Shape, ShapeError> {
        Err(ShapeError::Unexpected)
    }
    fn serialize_f64(self, _: f64) -> Result<Shape, ShapeError> {
        Err(ShapeError::Unexpected)
    }
    fn serialize_char(self, _: char) -> Result<Shape, ShapeError> {
        Err(ShapeError::Unexpected)
    }
    fn serialize_str(self, _: &str) -> Result<Shape, ShapeError> {
        Err(ShapeError::Unexpected)
    }
    fn serialize_bytes(self, _: &[u8]) -> Result<Shape, ShapeError> {
        Err(ShapeError::Unexpected)
    }
    fn serialize_none(self) -> Result<Shape, ShapeError> {
        Err(ShapeError::Unexpected)
    }
    fn serialize_some<T: Serialize + ?Sized>(self, _: &T) -> Result<Shape, ShapeError> {
        Err(ShapeError::Unexpected)
    }
    fn serialize_unit(self) -> Result<Shape, ShapeError> {
        Err(ShapeError::Unexpected)
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<Shape, ShapeError> {
        Err(ShapeError::Unexpected)
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<Shape, ShapeError> {
        Err(ShapeError::Unexpected)
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, ShapeError> {
        Err(ShapeError::Unexpected)
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleStruct, ShapeError> {
        Err(ShapeError::Unexpected)
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleVariant, ShapeError> {
        Err(ShapeError::Unexpected)
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, ShapeError> {
        Err(ShapeError::Unexpected)
    }
    fn serialize_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStruct, ShapeError> {
        Err(ShapeError::Unexpected)
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStructVariant, ShapeError> {
        Err(ShapeError::Unexpected)
    }
}

#[test]
fn schema_projection_preserves_legacy_unit_variant_names_and_ordinals() {
    assert_eq!(
        Algorithm::LEGACY_ALGORITHM_JSON_LABEL_ED25519
            .serialize_legacy(Capture)
            .unwrap(),
        Shape::Unit("Algorithm", 0, "Ed25519")
    );
    assert_eq!(
        Algorithm::LEGACY_ALGORITHM_JSON_LABEL_ML_KEM1024
            .serialize_legacy(Capture)
            .unwrap(),
        Shape::Unit("Algorithm", 6, "MlKem1024")
    );
    assert_eq!(
        Severity::DID_VALIDATION_SEVERITY_WARNING
            .serialize_legacy(Capture)
            .unwrap(),
        Shape::Unit("DidValidationSeverity", 1, "warning")
    );
    assert_eq!(
        CodeChallengeMethod::CODE_CHALLENGE_METHOD_S256
            .serialize_legacy(Capture)
            .unwrap(),
        Shape::Unit("CodeChallengeMethod", 0, "S256")
    );
    assert_eq!(
        GrantType::GRANT_TYPE_PRE_AUTHORIZED_CODE
            .serialize_legacy(Capture)
            .unwrap(),
        Shape::Unit(
            "GrantType",
            2,
            "urn:ietf:params:oauth:grant-type:pre-authorized_code"
        )
    );
    assert_eq!(
        ProtocolProfile::PROTOCOL_PROFILE_TS5_V1_6
            .serialize_legacy(Capture)
            .unwrap(),
        Shape::Unit("ProtocolProfile", 1, "Ts5V1_6")
    );
    assert_eq!(
        TokenStatusBits::TOKEN_STATUS_BITS_EIGHT
            .serialize_legacy(Capture)
            .unwrap(),
        Shape::Unit("TokenStatusBits", 3, "Eight")
    );
    assert_eq!(
        StatusPurpose::STATUS_PURPOSE_UNSPECIFIED
            .serialize_legacy(Capture)
            .unwrap(),
        Shape::Unit("StatusPurpose", 0, "Unspecified")
    );
}

#[test]
fn generated_digest_keeps_the_original_newtype_and_fixed_octet_tuple() {
    let bytes: Vec<u8> = (0..32).collect();
    let value = ArtifactDigest::default().with_value(bytes.clone());
    assert_eq!(
        value.serialize(Capture).unwrap(),
        Shape::Digest("ArtifactDigest", 32)
    );
    assert_eq!(
        serde_json::to_vec(&value).unwrap(),
        serde_json::to_vec(&bytes).unwrap()
    );
    assert!(serde_json::to_vec(&ArtifactDigest::default().with_value(vec![0; 31])).is_err());
}

#[test]
fn enum_decoding_retains_legacy_shapes_and_redacts_rejected_labels() {
    for json in ["\"warning\"", "{\"warning\":null}"] {
        let mut parser = serde_json::Deserializer::from_str(json);
        assert_eq!(
            Severity::deserialize_legacy(&mut parser).unwrap(),
            Severity::DID_VALIDATION_SEVERITY_WARNING
        );
    }
    for json in [
        "\"private-unknown-enum-label\"",
        "null",
        "[]",
        "{\"warning\":true}",
    ] {
        let mut parser = serde_json::Deserializer::from_str(json);
        let error = Severity::deserialize_legacy(&mut parser).unwrap_err();
        assert!(!error.to_string().contains("private-unknown-enum-label"));
    }
}

#[test]
fn diagnostic_and_revocation_enums_keep_unit_variant_ordinals() {
    use reallyme_ssi_proto::generated::legacy_did_validation::{
        DidValidationCode, DidValidationLocation,
    };
    use reallyme_ssi_proto::generated::legacy_revocation::{RevocationSource, SoftFailMode};
    assert_eq!(
        DidValidationCode::IdentifierInvalid
            .serialize_legacy(Capture)
            .unwrap(),
        Shape::Unit("DidValidationCode", 1, "identifier_invalid")
    );
    assert_eq!(
        DidValidationLocation::Id.serialize_legacy(Capture).unwrap(),
        Shape::Unit("DidValidationLocation", 2, "id")
    );
    assert_eq!(
        SoftFailMode::Strict.serialize_legacy(Capture).unwrap(),
        Shape::Unit("SoftFailMode", 0, "Strict")
    );
    assert_eq!(
        RevocationSource::Ocsp.serialize_legacy(Capture).unwrap(),
        Shape::Unit("RevocationSource", 0, "Ocsp")
    );
}
