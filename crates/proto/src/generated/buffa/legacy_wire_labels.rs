// Generated from protobuf legacy_json_name options. DO NOT EDIT.

impl crate::legacy_wire_value::LegacyWireValue
    for crate::generated::proto::identity::contact::v1::ContactMessageKind
{
    const TYPE_NAME: &'static str = "ContactMessageKind";
    const NAMES: &'static [&'static str] = &["engagement", "request", "response"];
    const LABELS: &'static [(Self, &'static str, u32)] = &[
        (Self::CONTACT_MESSAGE_KIND_ENGAGEMENT, "engagement", 0),
        (Self::CONTACT_MESSAGE_KIND_REQUEST, "request", 1),
        (Self::CONTACT_MESSAGE_KIND_RESPONSE, "response", 2),
    ];
}
impl crate::generated::proto::identity::contact::v1::ContactMessageKind {
    /// Established legacy JSON spelling declared by the schema.
    pub const CONTACT_MESSAGE_KIND_ENGAGEMENT_JSON_NAME: &'static str = "engagement";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const CONTACT_MESSAGE_KIND_ENGAGEMENT_SERDE_INDEX: u32 = 0;
    /// Established legacy JSON spelling declared by the schema.
    pub const CONTACT_MESSAGE_KIND_REQUEST_JSON_NAME: &'static str = "request";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const CONTACT_MESSAGE_KIND_REQUEST_SERDE_INDEX: u32 = 1;
    /// Established legacy JSON spelling declared by the schema.
    pub const CONTACT_MESSAGE_KIND_RESPONSE_JSON_NAME: &'static str = "response";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const CONTACT_MESSAGE_KIND_RESPONSE_SERDE_INDEX: u32 = 2;
    /// Resolve an exact legacy label without allocating or accepting unknown values.
    pub fn from_legacy_json_name(value: &str) -> Option<Self> {
        crate::legacy_wire_value::parse(value)
    }
    /// Borrow the legacy spelling of a supported enum value.
    pub fn legacy_json_name(self) -> Option<&'static str> {
        crate::legacy_wire_value::name(self)
    }
    /// Serialize through the schema's legacy JSON projection.
    pub fn serialize_legacy<S: ::serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        crate::legacy_wire_value::serialize(self, serializer)
    }
    /// Decode the established enum admission shape without retaining untrusted labels.
    pub fn deserialize_legacy<'de, D: ::serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        crate::legacy_wire_value::deserialize(deserializer)
    }
}

impl crate::legacy_wire_value::LegacyWireValue
    for crate::generated::legacy_credential::CommitmentEncoding
{
    const TYPE_NAME: &'static str = "CommitmentEncoding";
    const NAMES: &'static [&'static str] =
        &["RM-CV-JCS-V1", "RM-CV-PLAIN-JCS-V1", "RM-CV-TYPED-JCS-V1"];
    const LABELS: &'static [(Self, &'static str, u32)] = &[
        (
            Self::COMMITMENT_ENCODING_LEGACY_AMBIGUOUS,
            "RM-CV-JCS-V1",
            0,
        ),
        (Self::COMMITMENT_ENCODING_PLAIN_JCS, "RM-CV-PLAIN-JCS-V1", 1),
        (Self::COMMITMENT_ENCODING_TYPED_JCS, "RM-CV-TYPED-JCS-V1", 2),
    ];
}
impl crate::generated::legacy_credential::CommitmentEncoding {
    /// Established legacy JSON spelling declared by the schema.
    pub const COMMITMENT_ENCODING_LEGACY_AMBIGUOUS_JSON_NAME: &'static str = "RM-CV-JCS-V1";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const COMMITMENT_ENCODING_LEGACY_AMBIGUOUS_SERDE_INDEX: u32 = 0;
    /// Established legacy JSON spelling declared by the schema.
    pub const COMMITMENT_ENCODING_PLAIN_JCS_JSON_NAME: &'static str = "RM-CV-PLAIN-JCS-V1";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const COMMITMENT_ENCODING_PLAIN_JCS_SERDE_INDEX: u32 = 1;
    /// Established legacy JSON spelling declared by the schema.
    pub const COMMITMENT_ENCODING_TYPED_JCS_JSON_NAME: &'static str = "RM-CV-TYPED-JCS-V1";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const COMMITMENT_ENCODING_TYPED_JCS_SERDE_INDEX: u32 = 2;
    /// Resolve an exact legacy label without allocating or accepting unknown values.
    pub fn from_legacy_json_name(value: &str) -> Option<Self> {
        crate::legacy_wire_value::parse(value)
    }
    /// Borrow the legacy spelling of a supported enum value.
    pub fn legacy_json_name(self) -> Option<&'static str> {
        crate::legacy_wire_value::name(self)
    }
    /// Serialize through the schema's legacy JSON projection.
    pub fn serialize_legacy<S: ::serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        crate::legacy_wire_value::serialize(self, serializer)
    }
    /// Decode the established enum admission shape without retaining untrusted labels.
    pub fn deserialize_legacy<'de, D: ::serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        crate::legacy_wire_value::deserialize(deserializer)
    }
}

impl crate::legacy_wire_value::LegacyWireValue
    for crate::generated::legacy_credential::CommitmentValueKind
{
    const TYPE_NAME: &'static str = "CommitmentValueKind";
    const NAMES: &'static [&'static str] = &[
        "null",
        "boolean",
        "string",
        "signed",
        "unsigned",
        "decimal",
        "bytes",
        "date",
        "date-time",
        "array",
        "object",
    ];
    const LABELS: &'static [(Self, &'static str, u32)] = &[
        (Self::COMMITMENT_VALUE_KIND_NULL, "null", 0),
        (Self::COMMITMENT_VALUE_KIND_BOOLEAN, "boolean", 1),
        (Self::COMMITMENT_VALUE_KIND_STRING, "string", 2),
        (Self::COMMITMENT_VALUE_KIND_SIGNED, "signed", 3),
        (Self::COMMITMENT_VALUE_KIND_UNSIGNED, "unsigned", 4),
        (Self::COMMITMENT_VALUE_KIND_DECIMAL, "decimal", 5),
        (Self::COMMITMENT_VALUE_KIND_BYTES, "bytes", 6),
        (Self::COMMITMENT_VALUE_KIND_DATE, "date", 7),
        (Self::COMMITMENT_VALUE_KIND_DATE_TIME, "date-time", 8),
        (Self::COMMITMENT_VALUE_KIND_ARRAY, "array", 9),
        (Self::COMMITMENT_VALUE_KIND_OBJECT, "object", 10),
    ];
}
impl crate::generated::legacy_credential::CommitmentValueKind {
    /// Established legacy JSON spelling declared by the schema.
    pub const COMMITMENT_VALUE_KIND_NULL_JSON_NAME: &'static str = "null";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const COMMITMENT_VALUE_KIND_NULL_SERDE_INDEX: u32 = 0;
    /// Established legacy JSON spelling declared by the schema.
    pub const COMMITMENT_VALUE_KIND_BOOLEAN_JSON_NAME: &'static str = "boolean";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const COMMITMENT_VALUE_KIND_BOOLEAN_SERDE_INDEX: u32 = 1;
    /// Established legacy JSON spelling declared by the schema.
    pub const COMMITMENT_VALUE_KIND_STRING_JSON_NAME: &'static str = "string";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const COMMITMENT_VALUE_KIND_STRING_SERDE_INDEX: u32 = 2;
    /// Established legacy JSON spelling declared by the schema.
    pub const COMMITMENT_VALUE_KIND_SIGNED_JSON_NAME: &'static str = "signed";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const COMMITMENT_VALUE_KIND_SIGNED_SERDE_INDEX: u32 = 3;
    /// Established legacy JSON spelling declared by the schema.
    pub const COMMITMENT_VALUE_KIND_UNSIGNED_JSON_NAME: &'static str = "unsigned";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const COMMITMENT_VALUE_KIND_UNSIGNED_SERDE_INDEX: u32 = 4;
    /// Established legacy JSON spelling declared by the schema.
    pub const COMMITMENT_VALUE_KIND_DECIMAL_JSON_NAME: &'static str = "decimal";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const COMMITMENT_VALUE_KIND_DECIMAL_SERDE_INDEX: u32 = 5;
    /// Established legacy JSON spelling declared by the schema.
    pub const COMMITMENT_VALUE_KIND_BYTES_JSON_NAME: &'static str = "bytes";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const COMMITMENT_VALUE_KIND_BYTES_SERDE_INDEX: u32 = 6;
    /// Established legacy JSON spelling declared by the schema.
    pub const COMMITMENT_VALUE_KIND_DATE_JSON_NAME: &'static str = "date";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const COMMITMENT_VALUE_KIND_DATE_SERDE_INDEX: u32 = 7;
    /// Established legacy JSON spelling declared by the schema.
    pub const COMMITMENT_VALUE_KIND_DATE_TIME_JSON_NAME: &'static str = "date-time";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const COMMITMENT_VALUE_KIND_DATE_TIME_SERDE_INDEX: u32 = 8;
    /// Established legacy JSON spelling declared by the schema.
    pub const COMMITMENT_VALUE_KIND_ARRAY_JSON_NAME: &'static str = "array";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const COMMITMENT_VALUE_KIND_ARRAY_SERDE_INDEX: u32 = 9;
    /// Established legacy JSON spelling declared by the schema.
    pub const COMMITMENT_VALUE_KIND_OBJECT_JSON_NAME: &'static str = "object";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const COMMITMENT_VALUE_KIND_OBJECT_SERDE_INDEX: u32 = 10;
    /// Resolve an exact legacy label without allocating or accepting unknown values.
    pub fn from_legacy_json_name(value: &str) -> Option<Self> {
        crate::legacy_wire_value::parse(value)
    }
    /// Borrow the legacy spelling of a supported enum value.
    pub fn legacy_json_name(self) -> Option<&'static str> {
        crate::legacy_wire_value::name(self)
    }
    /// Serialize through the schema's legacy JSON projection.
    pub fn serialize_legacy<S: ::serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        crate::legacy_wire_value::serialize(self, serializer)
    }
    /// Decode the established enum admission shape without retaining untrusted labels.
    pub fn deserialize_legacy<'de, D: ::serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        crate::legacy_wire_value::deserialize(deserializer)
    }
}

impl crate::legacy_wire_value::LegacyWireValue
    for crate::generated::proto::identity::credential::v1::DisclosureMode
{
    const TYPE_NAME: &'static str = "DisclosureMode";
    const NAMES: &'static [&'static str] = &[
        "Unspecified",
        "Hidden",
        "Reveal",
        "Eq",
        "Gte",
        "Lte",
        "Range",
        "MemberOfSet",
    ];
    const LABELS: &'static [(Self, &'static str, u32)] = &[
        (Self::DISCLOSURE_MODE_UNSPECIFIED, "Unspecified", 0),
        (Self::DISCLOSURE_MODE_HIDDEN, "Hidden", 1),
        (Self::DISCLOSURE_MODE_REVEAL, "Reveal", 2),
        (Self::DISCLOSURE_MODE_EQ, "Eq", 3),
        (Self::DISCLOSURE_MODE_GTE, "Gte", 4),
        (Self::DISCLOSURE_MODE_LTE, "Lte", 5),
        (Self::DISCLOSURE_MODE_RANGE, "Range", 6),
        (Self::DISCLOSURE_MODE_MEMBER_OF_SET, "MemberOfSet", 7),
    ];
}
impl crate::generated::proto::identity::credential::v1::DisclosureMode {
    /// Established legacy JSON spelling declared by the schema.
    pub const DISCLOSURE_MODE_UNSPECIFIED_JSON_NAME: &'static str = "Unspecified";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DISCLOSURE_MODE_UNSPECIFIED_SERDE_INDEX: u32 = 0;
    /// Established legacy JSON spelling declared by the schema.
    pub const DISCLOSURE_MODE_HIDDEN_JSON_NAME: &'static str = "Hidden";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DISCLOSURE_MODE_HIDDEN_SERDE_INDEX: u32 = 1;
    /// Established legacy JSON spelling declared by the schema.
    pub const DISCLOSURE_MODE_REVEAL_JSON_NAME: &'static str = "Reveal";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DISCLOSURE_MODE_REVEAL_SERDE_INDEX: u32 = 2;
    /// Established legacy JSON spelling declared by the schema.
    pub const DISCLOSURE_MODE_EQ_JSON_NAME: &'static str = "Eq";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DISCLOSURE_MODE_EQ_SERDE_INDEX: u32 = 3;
    /// Established legacy JSON spelling declared by the schema.
    pub const DISCLOSURE_MODE_GTE_JSON_NAME: &'static str = "Gte";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DISCLOSURE_MODE_GTE_SERDE_INDEX: u32 = 4;
    /// Established legacy JSON spelling declared by the schema.
    pub const DISCLOSURE_MODE_LTE_JSON_NAME: &'static str = "Lte";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DISCLOSURE_MODE_LTE_SERDE_INDEX: u32 = 5;
    /// Established legacy JSON spelling declared by the schema.
    pub const DISCLOSURE_MODE_RANGE_JSON_NAME: &'static str = "Range";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DISCLOSURE_MODE_RANGE_SERDE_INDEX: u32 = 6;
    /// Established legacy JSON spelling declared by the schema.
    pub const DISCLOSURE_MODE_MEMBER_OF_SET_JSON_NAME: &'static str = "MemberOfSet";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DISCLOSURE_MODE_MEMBER_OF_SET_SERDE_INDEX: u32 = 7;
    /// Resolve an exact legacy label without allocating or accepting unknown values.
    pub fn from_legacy_json_name(value: &str) -> Option<Self> {
        crate::legacy_wire_value::parse(value)
    }
    /// Borrow the legacy spelling of a supported enum value.
    pub fn legacy_json_name(self) -> Option<&'static str> {
        crate::legacy_wire_value::name(self)
    }
    /// Serialize through the schema's legacy JSON projection.
    pub fn serialize_legacy<S: ::serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        crate::legacy_wire_value::serialize(self, serializer)
    }
    /// Decode the established enum admission shape without retaining untrusted labels.
    pub fn deserialize_legacy<'de, D: ::serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        crate::legacy_wire_value::deserialize(deserializer)
    }
}

impl crate::legacy_wire_value::LegacyWireValue
    for crate::generated::proto::identity::credential::v1::StatusPurpose
{
    const TYPE_NAME: &'static str = "StatusPurpose";
    const NAMES: &'static [&'static str] = &["Unspecified", "Revocation", "Suspension"];
    const LABELS: &'static [(Self, &'static str, u32)] = &[
        (Self::STATUS_PURPOSE_UNSPECIFIED, "Unspecified", 0),
        (Self::STATUS_PURPOSE_REVOCATION, "Revocation", 1),
        (Self::STATUS_PURPOSE_SUSPENSION, "Suspension", 2),
    ];
}
impl crate::generated::proto::identity::credential::v1::StatusPurpose {
    /// Established legacy JSON spelling declared by the schema.
    pub const STATUS_PURPOSE_UNSPECIFIED_JSON_NAME: &'static str = "Unspecified";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const STATUS_PURPOSE_UNSPECIFIED_SERDE_INDEX: u32 = 0;
    /// Established legacy JSON spelling declared by the schema.
    pub const STATUS_PURPOSE_REVOCATION_JSON_NAME: &'static str = "Revocation";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const STATUS_PURPOSE_REVOCATION_SERDE_INDEX: u32 = 1;
    /// Established legacy JSON spelling declared by the schema.
    pub const STATUS_PURPOSE_SUSPENSION_JSON_NAME: &'static str = "Suspension";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const STATUS_PURPOSE_SUSPENSION_SERDE_INDEX: u32 = 2;
    /// Resolve an exact legacy label without allocating or accepting unknown values.
    pub fn from_legacy_json_name(value: &str) -> Option<Self> {
        crate::legacy_wire_value::parse(value)
    }
    /// Borrow the legacy spelling of a supported enum value.
    pub fn legacy_json_name(self) -> Option<&'static str> {
        crate::legacy_wire_value::name(self)
    }
    /// Serialize through the schema's legacy JSON projection.
    pub fn serialize_legacy<S: ::serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        crate::legacy_wire_value::serialize(self, serializer)
    }
    /// Decode the established enum admission shape without retaining untrusted labels.
    pub fn deserialize_legacy<'de, D: ::serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        crate::legacy_wire_value::deserialize(deserializer)
    }
}

impl crate::legacy_wire_value::LegacyWireValue
    for crate::generated::legacy_did_attestation::CoreAttestationAlgorithm
{
    const TYPE_NAME: &'static str = "CoreAttestationAlgorithm";
    const NAMES: &'static [&'static str] = &[
        "Ed25519",
        "X25519",
        "P-256",
        "secp256k1",
        "ML-DSA-87",
        "ML-KEM-768",
        "ML-KEM-1024",
        "SLH-DSA-SHA2-128s",
        "SLH-DSA-SHA2-256s",
    ];
    const LABELS: &'static [(Self, &'static str, u32)] = &[
        (Self::CORE_ATTESTATION_ALGORITHM_ED25519, "Ed25519", 0),
        (Self::CORE_ATTESTATION_ALGORITHM_X25519, "X25519", 1),
        (Self::CORE_ATTESTATION_ALGORITHM_P256, "P-256", 2),
        (Self::CORE_ATTESTATION_ALGORITHM_SECP256K1, "secp256k1", 3),
        (Self::CORE_ATTESTATION_ALGORITHM_ML_DSA87, "ML-DSA-87", 4),
        (Self::CORE_ATTESTATION_ALGORITHM_ML_KEM768, "ML-KEM-768", 5),
        (
            Self::CORE_ATTESTATION_ALGORITHM_ML_KEM1024,
            "ML-KEM-1024",
            6,
        ),
        (
            Self::CORE_ATTESTATION_ALGORITHM_SLH_DSA_SHA2_128S,
            "SLH-DSA-SHA2-128s",
            7,
        ),
        (
            Self::CORE_ATTESTATION_ALGORITHM_SLH_DSA_SHA2_256S,
            "SLH-DSA-SHA2-256s",
            8,
        ),
    ];
}
impl crate::generated::legacy_did_attestation::CoreAttestationAlgorithm {
    /// Established legacy JSON spelling declared by the schema.
    pub const CORE_ATTESTATION_ALGORITHM_ED25519_JSON_NAME: &'static str = "Ed25519";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const CORE_ATTESTATION_ALGORITHM_ED25519_SERDE_INDEX: u32 = 0;
    /// Established legacy JSON spelling declared by the schema.
    pub const CORE_ATTESTATION_ALGORITHM_X25519_JSON_NAME: &'static str = "X25519";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const CORE_ATTESTATION_ALGORITHM_X25519_SERDE_INDEX: u32 = 1;
    /// Established legacy JSON spelling declared by the schema.
    pub const CORE_ATTESTATION_ALGORITHM_P256_JSON_NAME: &'static str = "P-256";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const CORE_ATTESTATION_ALGORITHM_P256_SERDE_INDEX: u32 = 2;
    /// Established legacy JSON spelling declared by the schema.
    pub const CORE_ATTESTATION_ALGORITHM_SECP256K1_JSON_NAME: &'static str = "secp256k1";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const CORE_ATTESTATION_ALGORITHM_SECP256K1_SERDE_INDEX: u32 = 3;
    /// Established legacy JSON spelling declared by the schema.
    pub const CORE_ATTESTATION_ALGORITHM_ML_DSA87_JSON_NAME: &'static str = "ML-DSA-87";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const CORE_ATTESTATION_ALGORITHM_ML_DSA87_SERDE_INDEX: u32 = 4;
    /// Established legacy JSON spelling declared by the schema.
    pub const CORE_ATTESTATION_ALGORITHM_ML_KEM768_JSON_NAME: &'static str = "ML-KEM-768";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const CORE_ATTESTATION_ALGORITHM_ML_KEM768_SERDE_INDEX: u32 = 5;
    /// Established legacy JSON spelling declared by the schema.
    pub const CORE_ATTESTATION_ALGORITHM_ML_KEM1024_JSON_NAME: &'static str = "ML-KEM-1024";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const CORE_ATTESTATION_ALGORITHM_ML_KEM1024_SERDE_INDEX: u32 = 6;
    /// Established legacy JSON spelling declared by the schema.
    pub const CORE_ATTESTATION_ALGORITHM_SLH_DSA_SHA2_128S_JSON_NAME: &'static str =
        "SLH-DSA-SHA2-128s";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const CORE_ATTESTATION_ALGORITHM_SLH_DSA_SHA2_128S_SERDE_INDEX: u32 = 7;
    /// Established legacy JSON spelling declared by the schema.
    pub const CORE_ATTESTATION_ALGORITHM_SLH_DSA_SHA2_256S_JSON_NAME: &'static str =
        "SLH-DSA-SHA2-256s";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const CORE_ATTESTATION_ALGORITHM_SLH_DSA_SHA2_256S_SERDE_INDEX: u32 = 8;
    /// Resolve an exact legacy label without allocating or accepting unknown values.
    pub fn from_legacy_json_name(value: &str) -> Option<Self> {
        crate::legacy_wire_value::parse(value)
    }
    /// Borrow the legacy spelling of a supported enum value.
    pub fn legacy_json_name(self) -> Option<&'static str> {
        crate::legacy_wire_value::name(self)
    }
    /// Serialize through the schema's legacy JSON projection.
    pub fn serialize_legacy<S: ::serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        crate::legacy_wire_value::serialize(self, serializer)
    }
    /// Decode the established enum admission shape without retaining untrusted labels.
    pub fn deserialize_legacy<'de, D: ::serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        crate::legacy_wire_value::deserialize(deserializer)
    }
}

impl crate::legacy_wire_value::LegacyWireValue
    for crate::generated::legacy_did_attestation::DataIntegrityAlgorithm
{
    const TYPE_NAME: &'static str = "DataIntegrityAlgorithm";
    const NAMES: &'static [&'static str] = &["ES256"];
    const LABELS: &'static [(Self, &'static str, u32)] =
        &[(Self::DATA_INTEGRITY_ALGORITHM_ES256, "ES256", 0)];
}
impl crate::generated::legacy_did_attestation::DataIntegrityAlgorithm {
    /// Established legacy JSON spelling declared by the schema.
    pub const DATA_INTEGRITY_ALGORITHM_ES256_JSON_NAME: &'static str = "ES256";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DATA_INTEGRITY_ALGORITHM_ES256_SERDE_INDEX: u32 = 0;
    /// Resolve an exact legacy label without allocating or accepting unknown values.
    pub fn from_legacy_json_name(value: &str) -> Option<Self> {
        crate::legacy_wire_value::parse(value)
    }
    /// Borrow the legacy spelling of a supported enum value.
    pub fn legacy_json_name(self) -> Option<&'static str> {
        crate::legacy_wire_value::name(self)
    }
    /// Serialize through the schema's legacy JSON projection.
    pub fn serialize_legacy<S: ::serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        crate::legacy_wire_value::serialize(self, serializer)
    }
    /// Decode the established enum admission shape without retaining untrusted labels.
    pub fn deserialize_legacy<'de, D: ::serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        crate::legacy_wire_value::deserialize(deserializer)
    }
}

impl crate::legacy_wire_value::LegacyWireValue
    for crate::generated::legacy_did_validation::DidValidationCode
{
    const TYPE_NAME: &'static str = "DidValidationCode";
    const NAMES: &'static [&'static str] = &[
        "context_invalid",
        "identifier_invalid",
        "controller_invalid",
        "also_known_as_invalid",
        "core_state_invalid",
        "core_cbor_encoding_invalid",
        "core_cbor_canonical_invalid",
        "core_cid_mismatch",
        "core_shape_invalid",
        "core_projection_mismatch",
        "verification_method_invalid",
        "relationship_invalid",
        "service_invalid",
        "update_policy_invalid",
        "attestation_invalid",
        "attestation_signature_invalid",
        "attestation_policy_not_satisfied",
        "data_integrity_proof_invalid",
        "domain_binding_invalid",
        "domain_verification_skipped",
        "domain_verification_failed",
        "domain_verification_unavailable",
        "internal_invariant_violation",
        "transition_authority_unverified",
        "transition_invalid",
        "transition_equivocation",
        "resource_limit_exceeded",
    ];
    const LABELS: &'static [(Self, &'static str, u32)] = &[
        (
            Self::DID_VALIDATION_CODE_CONTEXT_INVALID,
            "context_invalid",
            0,
        ),
        (
            Self::DID_VALIDATION_CODE_IDENTIFIER_INVALID,
            "identifier_invalid",
            1,
        ),
        (
            Self::DID_VALIDATION_CODE_CONTROLLER_INVALID,
            "controller_invalid",
            2,
        ),
        (
            Self::DID_VALIDATION_CODE_ALSO_KNOWN_AS_INVALID,
            "also_known_as_invalid",
            3,
        ),
        (
            Self::DID_VALIDATION_CODE_CORE_STATE_INVALID,
            "core_state_invalid",
            4,
        ),
        (
            Self::DID_VALIDATION_CODE_CORE_CBOR_ENCODING_INVALID,
            "core_cbor_encoding_invalid",
            5,
        ),
        (
            Self::DID_VALIDATION_CODE_CORE_CBOR_CANONICAL_INVALID,
            "core_cbor_canonical_invalid",
            6,
        ),
        (
            Self::DID_VALIDATION_CODE_CORE_CID_MISMATCH,
            "core_cid_mismatch",
            7,
        ),
        (
            Self::DID_VALIDATION_CODE_CORE_SHAPE_INVALID,
            "core_shape_invalid",
            8,
        ),
        (
            Self::DID_VALIDATION_CODE_CORE_PROJECTION_MISMATCH,
            "core_projection_mismatch",
            9,
        ),
        (
            Self::DID_VALIDATION_CODE_VERIFICATION_METHOD_INVALID,
            "verification_method_invalid",
            10,
        ),
        (
            Self::DID_VALIDATION_CODE_RELATIONSHIP_INVALID,
            "relationship_invalid",
            11,
        ),
        (
            Self::DID_VALIDATION_CODE_SERVICE_INVALID,
            "service_invalid",
            12,
        ),
        (
            Self::DID_VALIDATION_CODE_UPDATE_POLICY_INVALID,
            "update_policy_invalid",
            13,
        ),
        (
            Self::DID_VALIDATION_CODE_ATTESTATION_INVALID,
            "attestation_invalid",
            14,
        ),
        (
            Self::DID_VALIDATION_CODE_ATTESTATION_SIGNATURE_INVALID,
            "attestation_signature_invalid",
            15,
        ),
        (
            Self::DID_VALIDATION_CODE_ATTESTATION_POLICY_NOT_SATISFIED,
            "attestation_policy_not_satisfied",
            16,
        ),
        (
            Self::DID_VALIDATION_CODE_DATA_INTEGRITY_PROOF_INVALID,
            "data_integrity_proof_invalid",
            17,
        ),
        (
            Self::DID_VALIDATION_CODE_DOMAIN_BINDING_INVALID,
            "domain_binding_invalid",
            18,
        ),
        (
            Self::DID_VALIDATION_CODE_DOMAIN_VERIFICATION_SKIPPED,
            "domain_verification_skipped",
            19,
        ),
        (
            Self::DID_VALIDATION_CODE_DOMAIN_VERIFICATION_FAILED,
            "domain_verification_failed",
            20,
        ),
        (
            Self::DID_VALIDATION_CODE_DOMAIN_VERIFICATION_UNAVAILABLE,
            "domain_verification_unavailable",
            21,
        ),
        (
            Self::DID_VALIDATION_CODE_INTERNAL_INVARIANT_VIOLATION,
            "internal_invariant_violation",
            22,
        ),
        (
            Self::DID_VALIDATION_CODE_TRANSITION_AUTHORITY_UNVERIFIED,
            "transition_authority_unverified",
            23,
        ),
        (
            Self::DID_VALIDATION_CODE_TRANSITION_INVALID,
            "transition_invalid",
            24,
        ),
        (
            Self::DID_VALIDATION_CODE_TRANSITION_EQUIVOCATION,
            "transition_equivocation",
            25,
        ),
        (
            Self::DID_VALIDATION_CODE_RESOURCE_LIMIT_EXCEEDED,
            "resource_limit_exceeded",
            26,
        ),
    ];
}
impl crate::generated::legacy_did_validation::DidValidationCode {
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_CONTEXT_INVALID_JSON_NAME: &'static str = "context_invalid";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_CONTEXT_INVALID_SERDE_INDEX: u32 = 0;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_IDENTIFIER_INVALID_JSON_NAME: &'static str = "identifier_invalid";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_IDENTIFIER_INVALID_SERDE_INDEX: u32 = 1;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_CONTROLLER_INVALID_JSON_NAME: &'static str = "controller_invalid";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_CONTROLLER_INVALID_SERDE_INDEX: u32 = 2;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_ALSO_KNOWN_AS_INVALID_JSON_NAME: &'static str =
        "also_known_as_invalid";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_ALSO_KNOWN_AS_INVALID_SERDE_INDEX: u32 = 3;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_CORE_STATE_INVALID_JSON_NAME: &'static str = "core_state_invalid";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_CORE_STATE_INVALID_SERDE_INDEX: u32 = 4;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_CORE_CBOR_ENCODING_INVALID_JSON_NAME: &'static str =
        "core_cbor_encoding_invalid";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_CORE_CBOR_ENCODING_INVALID_SERDE_INDEX: u32 = 5;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_CORE_CBOR_CANONICAL_INVALID_JSON_NAME: &'static str =
        "core_cbor_canonical_invalid";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_CORE_CBOR_CANONICAL_INVALID_SERDE_INDEX: u32 = 6;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_CORE_CID_MISMATCH_JSON_NAME: &'static str = "core_cid_mismatch";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_CORE_CID_MISMATCH_SERDE_INDEX: u32 = 7;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_CORE_SHAPE_INVALID_JSON_NAME: &'static str = "core_shape_invalid";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_CORE_SHAPE_INVALID_SERDE_INDEX: u32 = 8;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_CORE_PROJECTION_MISMATCH_JSON_NAME: &'static str =
        "core_projection_mismatch";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_CORE_PROJECTION_MISMATCH_SERDE_INDEX: u32 = 9;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_VERIFICATION_METHOD_INVALID_JSON_NAME: &'static str =
        "verification_method_invalid";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_VERIFICATION_METHOD_INVALID_SERDE_INDEX: u32 = 10;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_RELATIONSHIP_INVALID_JSON_NAME: &'static str =
        "relationship_invalid";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_RELATIONSHIP_INVALID_SERDE_INDEX: u32 = 11;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_SERVICE_INVALID_JSON_NAME: &'static str = "service_invalid";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_SERVICE_INVALID_SERDE_INDEX: u32 = 12;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_UPDATE_POLICY_INVALID_JSON_NAME: &'static str =
        "update_policy_invalid";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_UPDATE_POLICY_INVALID_SERDE_INDEX: u32 = 13;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_ATTESTATION_INVALID_JSON_NAME: &'static str =
        "attestation_invalid";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_ATTESTATION_INVALID_SERDE_INDEX: u32 = 14;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_ATTESTATION_SIGNATURE_INVALID_JSON_NAME: &'static str =
        "attestation_signature_invalid";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_ATTESTATION_SIGNATURE_INVALID_SERDE_INDEX: u32 = 15;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_ATTESTATION_POLICY_NOT_SATISFIED_JSON_NAME: &'static str =
        "attestation_policy_not_satisfied";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_ATTESTATION_POLICY_NOT_SATISFIED_SERDE_INDEX: u32 = 16;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_DATA_INTEGRITY_PROOF_INVALID_JSON_NAME: &'static str =
        "data_integrity_proof_invalid";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_DATA_INTEGRITY_PROOF_INVALID_SERDE_INDEX: u32 = 17;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_DOMAIN_BINDING_INVALID_JSON_NAME: &'static str =
        "domain_binding_invalid";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_DOMAIN_BINDING_INVALID_SERDE_INDEX: u32 = 18;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_DOMAIN_VERIFICATION_SKIPPED_JSON_NAME: &'static str =
        "domain_verification_skipped";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_DOMAIN_VERIFICATION_SKIPPED_SERDE_INDEX: u32 = 19;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_DOMAIN_VERIFICATION_FAILED_JSON_NAME: &'static str =
        "domain_verification_failed";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_DOMAIN_VERIFICATION_FAILED_SERDE_INDEX: u32 = 20;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_DOMAIN_VERIFICATION_UNAVAILABLE_JSON_NAME: &'static str =
        "domain_verification_unavailable";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_DOMAIN_VERIFICATION_UNAVAILABLE_SERDE_INDEX: u32 = 21;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_INTERNAL_INVARIANT_VIOLATION_JSON_NAME: &'static str =
        "internal_invariant_violation";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_INTERNAL_INVARIANT_VIOLATION_SERDE_INDEX: u32 = 22;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_TRANSITION_AUTHORITY_UNVERIFIED_JSON_NAME: &'static str =
        "transition_authority_unverified";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_TRANSITION_AUTHORITY_UNVERIFIED_SERDE_INDEX: u32 = 23;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_TRANSITION_INVALID_JSON_NAME: &'static str = "transition_invalid";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_TRANSITION_INVALID_SERDE_INDEX: u32 = 24;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_TRANSITION_EQUIVOCATION_JSON_NAME: &'static str =
        "transition_equivocation";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_TRANSITION_EQUIVOCATION_SERDE_INDEX: u32 = 25;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_CODE_RESOURCE_LIMIT_EXCEEDED_JSON_NAME: &'static str =
        "resource_limit_exceeded";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_CODE_RESOURCE_LIMIT_EXCEEDED_SERDE_INDEX: u32 = 26;
    /// Resolve an exact legacy label without allocating or accepting unknown values.
    pub fn from_legacy_json_name(value: &str) -> Option<Self> {
        crate::legacy_wire_value::parse(value)
    }
    /// Borrow the legacy spelling of a supported enum value.
    pub fn legacy_json_name(self) -> Option<&'static str> {
        crate::legacy_wire_value::name(self)
    }
    /// Serialize through the schema's legacy JSON projection.
    pub fn serialize_legacy<S: ::serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        crate::legacy_wire_value::serialize(self, serializer)
    }
    /// Decode the established enum admission shape without retaining untrusted labels.
    pub fn deserialize_legacy<'de, D: ::serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        crate::legacy_wire_value::deserialize(deserializer)
    }
}

impl crate::legacy_wire_value::LegacyWireValue
    for crate::generated::legacy_did_validation::DidValidationLocation
{
    const TYPE_NAME: &'static str = "DidValidationLocation";
    const NAMES: &'static [&'static str] = &[
        "document",
        "context",
        "id",
        "controller",
        "also_known_as",
        "core",
        "key_history",
        "nonce",
        "verification_method",
        "relationship",
        "service",
        "update_policy",
        "attestation",
        "data_integrity_proof",
        "domain_verification",
    ];
    const LABELS: &'static [(Self, &'static str, u32)] = &[
        (Self::DID_VALIDATION_LOCATION_DOCUMENT, "document", 0),
        (Self::DID_VALIDATION_LOCATION_CONTEXT, "context", 1),
        (Self::DID_VALIDATION_LOCATION_ID, "id", 2),
        (Self::DID_VALIDATION_LOCATION_CONTROLLER, "controller", 3),
        (
            Self::DID_VALIDATION_LOCATION_ALSO_KNOWN_AS,
            "also_known_as",
            4,
        ),
        (Self::DID_VALIDATION_LOCATION_CORE, "core", 5),
        (Self::DID_VALIDATION_LOCATION_KEY_HISTORY, "key_history", 6),
        (Self::DID_VALIDATION_LOCATION_NONCE, "nonce", 7),
        (
            Self::DID_VALIDATION_LOCATION_VERIFICATION_METHOD,
            "verification_method",
            8,
        ),
        (
            Self::DID_VALIDATION_LOCATION_RELATIONSHIP,
            "relationship",
            9,
        ),
        (Self::DID_VALIDATION_LOCATION_SERVICE, "service", 10),
        (
            Self::DID_VALIDATION_LOCATION_UPDATE_POLICY,
            "update_policy",
            11,
        ),
        (Self::DID_VALIDATION_LOCATION_ATTESTATION, "attestation", 12),
        (
            Self::DID_VALIDATION_LOCATION_DATA_INTEGRITY_PROOF,
            "data_integrity_proof",
            13,
        ),
        (
            Self::DID_VALIDATION_LOCATION_DOMAIN_VERIFICATION,
            "domain_verification",
            14,
        ),
    ];
}
impl crate::generated::legacy_did_validation::DidValidationLocation {
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_LOCATION_DOCUMENT_JSON_NAME: &'static str = "document";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_LOCATION_DOCUMENT_SERDE_INDEX: u32 = 0;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_LOCATION_CONTEXT_JSON_NAME: &'static str = "context";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_LOCATION_CONTEXT_SERDE_INDEX: u32 = 1;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_LOCATION_ID_JSON_NAME: &'static str = "id";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_LOCATION_ID_SERDE_INDEX: u32 = 2;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_LOCATION_CONTROLLER_JSON_NAME: &'static str = "controller";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_LOCATION_CONTROLLER_SERDE_INDEX: u32 = 3;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_LOCATION_ALSO_KNOWN_AS_JSON_NAME: &'static str = "also_known_as";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_LOCATION_ALSO_KNOWN_AS_SERDE_INDEX: u32 = 4;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_LOCATION_CORE_JSON_NAME: &'static str = "core";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_LOCATION_CORE_SERDE_INDEX: u32 = 5;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_LOCATION_KEY_HISTORY_JSON_NAME: &'static str = "key_history";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_LOCATION_KEY_HISTORY_SERDE_INDEX: u32 = 6;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_LOCATION_NONCE_JSON_NAME: &'static str = "nonce";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_LOCATION_NONCE_SERDE_INDEX: u32 = 7;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_LOCATION_VERIFICATION_METHOD_JSON_NAME: &'static str =
        "verification_method";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_LOCATION_VERIFICATION_METHOD_SERDE_INDEX: u32 = 8;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_LOCATION_RELATIONSHIP_JSON_NAME: &'static str = "relationship";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_LOCATION_RELATIONSHIP_SERDE_INDEX: u32 = 9;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_LOCATION_SERVICE_JSON_NAME: &'static str = "service";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_LOCATION_SERVICE_SERDE_INDEX: u32 = 10;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_LOCATION_UPDATE_POLICY_JSON_NAME: &'static str = "update_policy";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_LOCATION_UPDATE_POLICY_SERDE_INDEX: u32 = 11;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_LOCATION_ATTESTATION_JSON_NAME: &'static str = "attestation";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_LOCATION_ATTESTATION_SERDE_INDEX: u32 = 12;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_LOCATION_DATA_INTEGRITY_PROOF_JSON_NAME: &'static str =
        "data_integrity_proof";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_LOCATION_DATA_INTEGRITY_PROOF_SERDE_INDEX: u32 = 13;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_LOCATION_DOMAIN_VERIFICATION_JSON_NAME: &'static str =
        "domain_verification";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_LOCATION_DOMAIN_VERIFICATION_SERDE_INDEX: u32 = 14;
    /// Resolve an exact legacy label without allocating or accepting unknown values.
    pub fn from_legacy_json_name(value: &str) -> Option<Self> {
        crate::legacy_wire_value::parse(value)
    }
    /// Borrow the legacy spelling of a supported enum value.
    pub fn legacy_json_name(self) -> Option<&'static str> {
        crate::legacy_wire_value::name(self)
    }
    /// Serialize through the schema's legacy JSON projection.
    pub fn serialize_legacy<S: ::serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        crate::legacy_wire_value::serialize(self, serializer)
    }
    /// Decode the established enum admission shape without retaining untrusted labels.
    pub fn deserialize_legacy<'de, D: ::serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        crate::legacy_wire_value::deserialize(deserializer)
    }
}

impl crate::legacy_wire_value::LegacyWireValue
    for crate::generated::legacy_did_validation::DidValidationSeverity
{
    const TYPE_NAME: &'static str = "DidValidationSeverity";
    const NAMES: &'static [&'static str] = &["error", "warning"];
    const LABELS: &'static [(Self, &'static str, u32)] = &[
        (Self::DID_VALIDATION_SEVERITY_ERROR, "error", 0),
        (Self::DID_VALIDATION_SEVERITY_WARNING, "warning", 1),
    ];
}
impl crate::generated::legacy_did_validation::DidValidationSeverity {
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_SEVERITY_ERROR_JSON_NAME: &'static str = "error";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_SEVERITY_ERROR_SERDE_INDEX: u32 = 0;
    /// Established legacy JSON spelling declared by the schema.
    pub const DID_VALIDATION_SEVERITY_WARNING_JSON_NAME: &'static str = "warning";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const DID_VALIDATION_SEVERITY_WARNING_SERDE_INDEX: u32 = 1;
    /// Resolve an exact legacy label without allocating or accepting unknown values.
    pub fn from_legacy_json_name(value: &str) -> Option<Self> {
        crate::legacy_wire_value::parse(value)
    }
    /// Borrow the legacy spelling of a supported enum value.
    pub fn legacy_json_name(self) -> Option<&'static str> {
        crate::legacy_wire_value::name(self)
    }
    /// Serialize through the schema's legacy JSON projection.
    pub fn serialize_legacy<S: ::serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        crate::legacy_wire_value::serialize(self, serializer)
    }
    /// Decode the established enum admission shape without retaining untrusted labels.
    pub fn deserialize_legacy<'de, D: ::serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        crate::legacy_wire_value::deserialize(deserializer)
    }
}

impl crate::legacy_wire_value::LegacyWireValue
    for crate::generated::legacy_registration::ProtocolProfile
{
    const TYPE_NAME: &'static str = "ProtocolProfile";
    const NAMES: &'static [&'static str] = &["Ts5V1_5", "Ts5V1_6", "EuReferenceLegacyV0_2_2"];
    const LABELS: &'static [(Self, &'static str, u32)] = &[
        (Self::PROTOCOL_PROFILE_TS5_V1_5, "Ts5V1_5", 0),
        (Self::PROTOCOL_PROFILE_TS5_V1_6, "Ts5V1_6", 1),
        (
            Self::PROTOCOL_PROFILE_EU_REFERENCE_LEGACY_V0_2_2,
            "EuReferenceLegacyV0_2_2",
            2,
        ),
    ];
}
impl crate::generated::legacy_registration::ProtocolProfile {
    /// Established legacy JSON spelling declared by the schema.
    pub const PROTOCOL_PROFILE_TS5_V1_5_JSON_NAME: &'static str = "Ts5V1_5";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const PROTOCOL_PROFILE_TS5_V1_5_SERDE_INDEX: u32 = 0;
    /// Established legacy JSON spelling declared by the schema.
    pub const PROTOCOL_PROFILE_TS5_V1_6_JSON_NAME: &'static str = "Ts5V1_6";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const PROTOCOL_PROFILE_TS5_V1_6_SERDE_INDEX: u32 = 1;
    /// Established legacy JSON spelling declared by the schema.
    pub const PROTOCOL_PROFILE_EU_REFERENCE_LEGACY_V0_2_2_JSON_NAME: &'static str =
        "EuReferenceLegacyV0_2_2";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const PROTOCOL_PROFILE_EU_REFERENCE_LEGACY_V0_2_2_SERDE_INDEX: u32 = 2;
    /// Resolve an exact legacy label without allocating or accepting unknown values.
    pub fn from_legacy_json_name(value: &str) -> Option<Self> {
        crate::legacy_wire_value::parse(value)
    }
    /// Borrow the legacy spelling of a supported enum value.
    pub fn legacy_json_name(self) -> Option<&'static str> {
        crate::legacy_wire_value::name(self)
    }
    /// Serialize through the schema's legacy JSON projection.
    pub fn serialize_legacy<S: ::serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        crate::legacy_wire_value::serialize(self, serializer)
    }
    /// Decode the established enum admission shape without retaining untrusted labels.
    pub fn deserialize_legacy<'de, D: ::serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        crate::legacy_wire_value::deserialize(deserializer)
    }
}

impl crate::legacy_wire_value::LegacyWireValue
    for crate::generated::legacy_registration::WrpEntitlement
{
    const TYPE_NAME: &'static str = "WrpEntitlement";
    const NAMES: &'static [&'static str] = &[
        "https://uri.etsi.org/19475/Entitlement/Service_Provider",
        "https://uri.etsi.org/19475/Entitlement/QEAA_Provider",
        "https://uri.etsi.org/19475/Entitlement/Non_Q_EAA_Provider",
        "https://uri.etsi.org/19475/Entitlement/PUB_EAA_Provider",
        "https://uri.etsi.org/19475/Entitlement/PID_Provider",
        "https://uri.etsi.org/19475/Entitlement/QCert_for_ESeal_Provider",
        "https://uri.etsi.org/19475/Entitlement/QCert_for_ESig_Provider",
        "https://uri.etsi.org/19475/Entitlement/rQSealCDs_Provider",
        "https://uri.etsi.org/19475/Entitlement/rQSigCDs_Provider",
        "https://uri.etsi.org/19475/Entitlement/ESig_ESeal_Creation_Provider",
    ];
    const LABELS: &'static [(Self, &'static str, u32)] = &[
        (
            Self::WRP_ENTITLEMENT_SERVICE_PROVIDER,
            "https://uri.etsi.org/19475/Entitlement/Service_Provider",
            0,
        ),
        (
            Self::WRP_ENTITLEMENT_QUALIFIED_EAA_PROVIDER,
            "https://uri.etsi.org/19475/Entitlement/QEAA_Provider",
            1,
        ),
        (
            Self::WRP_ENTITLEMENT_NON_QUALIFIED_EAA_PROVIDER,
            "https://uri.etsi.org/19475/Entitlement/Non_Q_EAA_Provider",
            2,
        ),
        (
            Self::WRP_ENTITLEMENT_PUBLIC_SECTOR_EAA_PROVIDER,
            "https://uri.etsi.org/19475/Entitlement/PUB_EAA_Provider",
            3,
        ),
        (
            Self::WRP_ENTITLEMENT_PID_PROVIDER,
            "https://uri.etsi.org/19475/Entitlement/PID_Provider",
            4,
        ),
        (
            Self::WRP_ENTITLEMENT_QUALIFIED_ESEAL_CERTIFICATE_PROVIDER,
            "https://uri.etsi.org/19475/Entitlement/QCert_for_ESeal_Provider",
            5,
        ),
        (
            Self::WRP_ENTITLEMENT_QUALIFIED_ESIGNATURE_CERTIFICATE_PROVIDER,
            "https://uri.etsi.org/19475/Entitlement/QCert_for_ESig_Provider",
            6,
        ),
        (
            Self::WRP_ENTITLEMENT_REMOTE_QUALIFIED_ESEAL_DEVICE_PROVIDER,
            "https://uri.etsi.org/19475/Entitlement/rQSealCDs_Provider",
            7,
        ),
        (
            Self::WRP_ENTITLEMENT_REMOTE_QUALIFIED_ESIGNATURE_DEVICE_PROVIDER,
            "https://uri.etsi.org/19475/Entitlement/rQSigCDs_Provider",
            8,
        ),
        (
            Self::WRP_ENTITLEMENT_ESIGNATURE_ESEAL_CREATION_PROVIDER,
            "https://uri.etsi.org/19475/Entitlement/ESig_ESeal_Creation_Provider",
            9,
        ),
    ];
}
impl crate::generated::legacy_registration::WrpEntitlement {
    /// Established legacy JSON spelling declared by the schema.
    pub const WRP_ENTITLEMENT_SERVICE_PROVIDER_JSON_NAME: &'static str =
        "https://uri.etsi.org/19475/Entitlement/Service_Provider";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const WRP_ENTITLEMENT_SERVICE_PROVIDER_SERDE_INDEX: u32 = 0;
    /// Established legacy JSON spelling declared by the schema.
    pub const WRP_ENTITLEMENT_QUALIFIED_EAA_PROVIDER_JSON_NAME: &'static str =
        "https://uri.etsi.org/19475/Entitlement/QEAA_Provider";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const WRP_ENTITLEMENT_QUALIFIED_EAA_PROVIDER_SERDE_INDEX: u32 = 1;
    /// Established legacy JSON spelling declared by the schema.
    pub const WRP_ENTITLEMENT_NON_QUALIFIED_EAA_PROVIDER_JSON_NAME: &'static str =
        "https://uri.etsi.org/19475/Entitlement/Non_Q_EAA_Provider";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const WRP_ENTITLEMENT_NON_QUALIFIED_EAA_PROVIDER_SERDE_INDEX: u32 = 2;
    /// Established legacy JSON spelling declared by the schema.
    pub const WRP_ENTITLEMENT_PUBLIC_SECTOR_EAA_PROVIDER_JSON_NAME: &'static str =
        "https://uri.etsi.org/19475/Entitlement/PUB_EAA_Provider";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const WRP_ENTITLEMENT_PUBLIC_SECTOR_EAA_PROVIDER_SERDE_INDEX: u32 = 3;
    /// Established legacy JSON spelling declared by the schema.
    pub const WRP_ENTITLEMENT_PID_PROVIDER_JSON_NAME: &'static str =
        "https://uri.etsi.org/19475/Entitlement/PID_Provider";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const WRP_ENTITLEMENT_PID_PROVIDER_SERDE_INDEX: u32 = 4;
    /// Established legacy JSON spelling declared by the schema.
    pub const WRP_ENTITLEMENT_QUALIFIED_ESEAL_CERTIFICATE_PROVIDER_JSON_NAME: &'static str =
        "https://uri.etsi.org/19475/Entitlement/QCert_for_ESeal_Provider";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const WRP_ENTITLEMENT_QUALIFIED_ESEAL_CERTIFICATE_PROVIDER_SERDE_INDEX: u32 = 5;
    /// Established legacy JSON spelling declared by the schema.
    pub const WRP_ENTITLEMENT_QUALIFIED_ESIGNATURE_CERTIFICATE_PROVIDER_JSON_NAME: &'static str =
        "https://uri.etsi.org/19475/Entitlement/QCert_for_ESig_Provider";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const WRP_ENTITLEMENT_QUALIFIED_ESIGNATURE_CERTIFICATE_PROVIDER_SERDE_INDEX: u32 = 6;
    /// Established legacy JSON spelling declared by the schema.
    pub const WRP_ENTITLEMENT_REMOTE_QUALIFIED_ESEAL_DEVICE_PROVIDER_JSON_NAME: &'static str =
        "https://uri.etsi.org/19475/Entitlement/rQSealCDs_Provider";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const WRP_ENTITLEMENT_REMOTE_QUALIFIED_ESEAL_DEVICE_PROVIDER_SERDE_INDEX: u32 = 7;
    /// Established legacy JSON spelling declared by the schema.
    pub const WRP_ENTITLEMENT_REMOTE_QUALIFIED_ESIGNATURE_DEVICE_PROVIDER_JSON_NAME: &'static str =
        "https://uri.etsi.org/19475/Entitlement/rQSigCDs_Provider";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const WRP_ENTITLEMENT_REMOTE_QUALIFIED_ESIGNATURE_DEVICE_PROVIDER_SERDE_INDEX: u32 = 8;
    /// Established legacy JSON spelling declared by the schema.
    pub const WRP_ENTITLEMENT_ESIGNATURE_ESEAL_CREATION_PROVIDER_JSON_NAME: &'static str =
        "https://uri.etsi.org/19475/Entitlement/ESig_ESeal_Creation_Provider";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const WRP_ENTITLEMENT_ESIGNATURE_ESEAL_CREATION_PROVIDER_SERDE_INDEX: u32 = 9;
    /// Resolve an exact legacy label without allocating or accepting unknown values.
    pub fn from_legacy_json_name(value: &str) -> Option<Self> {
        crate::legacy_wire_value::parse(value)
    }
    /// Borrow the legacy spelling of a supported enum value.
    pub fn legacy_json_name(self) -> Option<&'static str> {
        crate::legacy_wire_value::name(self)
    }
    /// Serialize through the schema's legacy JSON projection.
    pub fn serialize_legacy<S: ::serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        crate::legacy_wire_value::serialize(self, serializer)
    }
    /// Decode the established enum admission shape without retaining untrusted labels.
    pub fn deserialize_legacy<'de, D: ::serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        crate::legacy_wire_value::deserialize(deserializer)
    }
}

impl crate::legacy_wire_value::LegacyWireValue
    for crate::generated::legacy_registration::ServiceRegistrationStatus
{
    const TYPE_NAME: &'static str = "ServiceRegistrationStatus";
    const NAMES: &'static [&'static str] = &["active", "suspended", "revoked"];
    const LABELS: &'static [(Self, &'static str, u32)] = &[
        (Self::SERVICE_REGISTRATION_STATUS_ACTIVE, "active", 0),
        (Self::SERVICE_REGISTRATION_STATUS_SUSPENDED, "suspended", 1),
        (Self::SERVICE_REGISTRATION_STATUS_REVOKED, "revoked", 2),
    ];
}
impl crate::generated::legacy_registration::ServiceRegistrationStatus {
    /// Established legacy JSON spelling declared by the schema.
    pub const SERVICE_REGISTRATION_STATUS_ACTIVE_JSON_NAME: &'static str = "active";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const SERVICE_REGISTRATION_STATUS_ACTIVE_SERDE_INDEX: u32 = 0;
    /// Established legacy JSON spelling declared by the schema.
    pub const SERVICE_REGISTRATION_STATUS_SUSPENDED_JSON_NAME: &'static str = "suspended";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const SERVICE_REGISTRATION_STATUS_SUSPENDED_SERDE_INDEX: u32 = 1;
    /// Established legacy JSON spelling declared by the schema.
    pub const SERVICE_REGISTRATION_STATUS_REVOKED_JSON_NAME: &'static str = "revoked";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const SERVICE_REGISTRATION_STATUS_REVOKED_SERDE_INDEX: u32 = 2;
    /// Resolve an exact legacy label without allocating or accepting unknown values.
    pub fn from_legacy_json_name(value: &str) -> Option<Self> {
        crate::legacy_wire_value::parse(value)
    }
    /// Borrow the legacy spelling of a supported enum value.
    pub fn legacy_json_name(self) -> Option<&'static str> {
        crate::legacy_wire_value::name(self)
    }
    /// Serialize through the schema's legacy JSON projection.
    pub fn serialize_legacy<S: ::serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        crate::legacy_wire_value::serialize(self, serializer)
    }
    /// Decode the established enum admission shape without retaining untrusted labels.
    pub fn deserialize_legacy<'de, D: ::serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        crate::legacy_wire_value::deserialize(deserializer)
    }
}

impl crate::legacy_wire_value::LegacyWireValue
    for crate::generated::legacy_oauth::CodeChallengeMethod
{
    const TYPE_NAME: &'static str = "CodeChallengeMethod";
    const NAMES: &'static [&'static str] = &["S256"];
    const LABELS: &'static [(Self, &'static str, u32)] =
        &[(Self::CODE_CHALLENGE_METHOD_S256, "S256", 0)];
}
impl crate::generated::legacy_oauth::CodeChallengeMethod {
    /// Established legacy JSON spelling declared by the schema.
    pub const CODE_CHALLENGE_METHOD_S256_JSON_NAME: &'static str = "S256";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const CODE_CHALLENGE_METHOD_S256_SERDE_INDEX: u32 = 0;
    /// Resolve an exact legacy label without allocating or accepting unknown values.
    pub fn from_legacy_json_name(value: &str) -> Option<Self> {
        crate::legacy_wire_value::parse(value)
    }
    /// Borrow the legacy spelling of a supported enum value.
    pub fn legacy_json_name(self) -> Option<&'static str> {
        crate::legacy_wire_value::name(self)
    }
    /// Serialize through the schema's legacy JSON projection.
    pub fn serialize_legacy<S: ::serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        crate::legacy_wire_value::serialize(self, serializer)
    }
    /// Decode the established enum admission shape without retaining untrusted labels.
    pub fn deserialize_legacy<'de, D: ::serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        crate::legacy_wire_value::deserialize(deserializer)
    }
}

impl crate::legacy_wire_value::LegacyWireValue for crate::generated::legacy_oauth::GrantType {
    const TYPE_NAME: &'static str = "GrantType";
    const NAMES: &'static [&'static str] = &[
        "authorization_code",
        "refresh_token",
        "urn:ietf:params:oauth:grant-type:pre-authorized_code",
    ];
    const LABELS: &'static [(Self, &'static str, u32)] = &[
        (Self::GRANT_TYPE_AUTHORIZATION_CODE, "authorization_code", 0),
        (Self::GRANT_TYPE_REFRESH_TOKEN, "refresh_token", 1),
        (
            Self::GRANT_TYPE_PRE_AUTHORIZED_CODE,
            "urn:ietf:params:oauth:grant-type:pre-authorized_code",
            2,
        ),
    ];
}
impl crate::generated::legacy_oauth::GrantType {
    /// Established legacy JSON spelling declared by the schema.
    pub const GRANT_TYPE_AUTHORIZATION_CODE_JSON_NAME: &'static str = "authorization_code";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const GRANT_TYPE_AUTHORIZATION_CODE_SERDE_INDEX: u32 = 0;
    /// Established legacy JSON spelling declared by the schema.
    pub const GRANT_TYPE_REFRESH_TOKEN_JSON_NAME: &'static str = "refresh_token";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const GRANT_TYPE_REFRESH_TOKEN_SERDE_INDEX: u32 = 1;
    /// Established legacy JSON spelling declared by the schema.
    pub const GRANT_TYPE_PRE_AUTHORIZED_CODE_JSON_NAME: &'static str =
        "urn:ietf:params:oauth:grant-type:pre-authorized_code";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const GRANT_TYPE_PRE_AUTHORIZED_CODE_SERDE_INDEX: u32 = 2;
    /// Resolve an exact legacy label without allocating or accepting unknown values.
    pub fn from_legacy_json_name(value: &str) -> Option<Self> {
        crate::legacy_wire_value::parse(value)
    }
    /// Borrow the legacy spelling of a supported enum value.
    pub fn legacy_json_name(self) -> Option<&'static str> {
        crate::legacy_wire_value::name(self)
    }
    /// Serialize through the schema's legacy JSON projection.
    pub fn serialize_legacy<S: ::serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        crate::legacy_wire_value::serialize(self, serializer)
    }
    /// Decode the established enum admission shape without retaining untrusted labels.
    pub fn deserialize_legacy<'de, D: ::serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        crate::legacy_wire_value::deserialize(deserializer)
    }
}

impl crate::legacy_wire_value::LegacyWireValue
    for crate::generated::legacy_disclosure_policy::LegacyAlgorithmJsonLabel
{
    const TYPE_NAME: &'static str = "Algorithm";
    const NAMES: &'static [&'static str] = &[
        "Ed25519",
        "X25519",
        "P256",
        "Secp256k1",
        "MlDsa87",
        "MlKem768",
        "MlKem1024",
        "SlhDsaSha2_128s",
        "SlhDsaSha2_256s",
    ];
    const LABELS: &'static [(Self, &'static str, u32)] = &[
        (Self::LEGACY_ALGORITHM_JSON_LABEL_ED25519, "Ed25519", 0),
        (Self::LEGACY_ALGORITHM_JSON_LABEL_X25519, "X25519", 1),
        (Self::LEGACY_ALGORITHM_JSON_LABEL_P256, "P256", 2),
        (Self::LEGACY_ALGORITHM_JSON_LABEL_SECP256K1, "Secp256k1", 3),
        (Self::LEGACY_ALGORITHM_JSON_LABEL_ML_DSA87, "MlDsa87", 4),
        (Self::LEGACY_ALGORITHM_JSON_LABEL_ML_KEM768, "MlKem768", 5),
        (Self::LEGACY_ALGORITHM_JSON_LABEL_ML_KEM1024, "MlKem1024", 6),
        (
            Self::LEGACY_ALGORITHM_JSON_LABEL_SLH_DSA_SHA2_128S,
            "SlhDsaSha2_128s",
            7,
        ),
        (
            Self::LEGACY_ALGORITHM_JSON_LABEL_SLH_DSA_SHA2_256S,
            "SlhDsaSha2_256s",
            8,
        ),
    ];
}
impl crate::generated::legacy_disclosure_policy::LegacyAlgorithmJsonLabel {
    /// Established legacy JSON spelling declared by the schema.
    pub const LEGACY_ALGORITHM_JSON_LABEL_ED25519_JSON_NAME: &'static str = "Ed25519";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const LEGACY_ALGORITHM_JSON_LABEL_ED25519_SERDE_INDEX: u32 = 0;
    /// Established legacy JSON spelling declared by the schema.
    pub const LEGACY_ALGORITHM_JSON_LABEL_X25519_JSON_NAME: &'static str = "X25519";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const LEGACY_ALGORITHM_JSON_LABEL_X25519_SERDE_INDEX: u32 = 1;
    /// Established legacy JSON spelling declared by the schema.
    pub const LEGACY_ALGORITHM_JSON_LABEL_P256_JSON_NAME: &'static str = "P256";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const LEGACY_ALGORITHM_JSON_LABEL_P256_SERDE_INDEX: u32 = 2;
    /// Established legacy JSON spelling declared by the schema.
    pub const LEGACY_ALGORITHM_JSON_LABEL_SECP256K1_JSON_NAME: &'static str = "Secp256k1";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const LEGACY_ALGORITHM_JSON_LABEL_SECP256K1_SERDE_INDEX: u32 = 3;
    /// Established legacy JSON spelling declared by the schema.
    pub const LEGACY_ALGORITHM_JSON_LABEL_ML_DSA87_JSON_NAME: &'static str = "MlDsa87";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const LEGACY_ALGORITHM_JSON_LABEL_ML_DSA87_SERDE_INDEX: u32 = 4;
    /// Established legacy JSON spelling declared by the schema.
    pub const LEGACY_ALGORITHM_JSON_LABEL_ML_KEM768_JSON_NAME: &'static str = "MlKem768";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const LEGACY_ALGORITHM_JSON_LABEL_ML_KEM768_SERDE_INDEX: u32 = 5;
    /// Established legacy JSON spelling declared by the schema.
    pub const LEGACY_ALGORITHM_JSON_LABEL_ML_KEM1024_JSON_NAME: &'static str = "MlKem1024";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const LEGACY_ALGORITHM_JSON_LABEL_ML_KEM1024_SERDE_INDEX: u32 = 6;
    /// Established legacy JSON spelling declared by the schema.
    pub const LEGACY_ALGORITHM_JSON_LABEL_SLH_DSA_SHA2_128S_JSON_NAME: &'static str =
        "SlhDsaSha2_128s";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const LEGACY_ALGORITHM_JSON_LABEL_SLH_DSA_SHA2_128S_SERDE_INDEX: u32 = 7;
    /// Established legacy JSON spelling declared by the schema.
    pub const LEGACY_ALGORITHM_JSON_LABEL_SLH_DSA_SHA2_256S_JSON_NAME: &'static str =
        "SlhDsaSha2_256s";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const LEGACY_ALGORITHM_JSON_LABEL_SLH_DSA_SHA2_256S_SERDE_INDEX: u32 = 8;
    /// Resolve an exact legacy label without allocating or accepting unknown values.
    pub fn from_legacy_json_name(value: &str) -> Option<Self> {
        crate::legacy_wire_value::parse(value)
    }
    /// Borrow the legacy spelling of a supported enum value.
    pub fn legacy_json_name(self) -> Option<&'static str> {
        crate::legacy_wire_value::name(self)
    }
    /// Serialize through the schema's legacy JSON projection.
    pub fn serialize_legacy<S: ::serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        crate::legacy_wire_value::serialize(self, serializer)
    }
    /// Decode the established enum admission shape without retaining untrusted labels.
    pub fn deserialize_legacy<'de, D: ::serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        crate::legacy_wire_value::deserialize(deserializer)
    }
}
impl crate::generated::legacy_disclosure_policy::LegacyAlgorithmJsonLabel {
    /// Canonical cryptographic identity declared by this label's schema option.
    pub fn crypto_algorithm_identifier(
        self,
    ) -> Option<
        ::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::CryptoAlgorithmIdentifier,
    > {
        match self {
Self::LEGACY_ALGORITHM_JSON_LABEL_ED25519 => Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::CryptoAlgorithmIdentifier { algorithm: Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier::Algorithm::Signature(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::SignatureAlgorithm::SIGNATURE_ALGORITHM_ED25519.into())) }),
Self::LEGACY_ALGORITHM_JSON_LABEL_X25519 => Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::CryptoAlgorithmIdentifier { algorithm: Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier::Algorithm::KeyAgreement(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::KeyAgreementAlgorithm::KEY_AGREEMENT_ALGORITHM_X25519.into())) }),
Self::LEGACY_ALGORITHM_JSON_LABEL_P256 => Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::CryptoAlgorithmIdentifier { algorithm: Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier::Algorithm::Signature(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::SignatureAlgorithm::SIGNATURE_ALGORITHM_ECDSA_P256_SHA256.into())) }),
Self::LEGACY_ALGORITHM_JSON_LABEL_SECP256K1 => Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::CryptoAlgorithmIdentifier { algorithm: Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier::Algorithm::Signature(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::SignatureAlgorithm::SIGNATURE_ALGORITHM_ECDSA_SECP256K1_SHA256.into())) }),
Self::LEGACY_ALGORITHM_JSON_LABEL_ML_DSA87 => Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::CryptoAlgorithmIdentifier { algorithm: Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier::Algorithm::Signature(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::SignatureAlgorithm::SIGNATURE_ALGORITHM_ML_DSA_87.into())) }),
Self::LEGACY_ALGORITHM_JSON_LABEL_ML_KEM768 => Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::CryptoAlgorithmIdentifier { algorithm: Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier::Algorithm::Kem(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::KemAlgorithm::KEM_ALGORITHM_ML_KEM_768.into())) }),
Self::LEGACY_ALGORITHM_JSON_LABEL_ML_KEM1024 => Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::CryptoAlgorithmIdentifier { algorithm: Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier::Algorithm::Kem(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::KemAlgorithm::KEM_ALGORITHM_ML_KEM_1024.into())) }),
Self::LEGACY_ALGORITHM_JSON_LABEL_SLH_DSA_SHA2_128S => Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::CryptoAlgorithmIdentifier { algorithm: Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier::Algorithm::Signature(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::SignatureAlgorithm::SIGNATURE_ALGORITHM_SLH_DSA_SHA2_128S.into())) }),
Self::LEGACY_ALGORITHM_JSON_LABEL_SLH_DSA_SHA2_256S => Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::CryptoAlgorithmIdentifier { algorithm: Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier::Algorithm::Signature(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::SignatureAlgorithm::SIGNATURE_ALGORITHM_SLH_DSA_SHA2_256S.into())) }),
_ => None, }
    }
    /// Resolve only schema-declared legacy labels for a canonical identity.
    pub fn from_crypto_algorithm_identifier(
        value: &::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::CryptoAlgorithmIdentifier,
    ) -> Option<Self> {
        if value == &(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::CryptoAlgorithmIdentifier { algorithm: Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier::Algorithm::Signature(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::SignatureAlgorithm::SIGNATURE_ALGORITHM_ED25519.into())) }) { return Some(Self::LEGACY_ALGORITHM_JSON_LABEL_ED25519); }
        if value == &(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::CryptoAlgorithmIdentifier { algorithm: Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier::Algorithm::KeyAgreement(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::KeyAgreementAlgorithm::KEY_AGREEMENT_ALGORITHM_X25519.into())) }) { return Some(Self::LEGACY_ALGORITHM_JSON_LABEL_X25519); }
        if value == &(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::CryptoAlgorithmIdentifier { algorithm: Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier::Algorithm::Signature(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::SignatureAlgorithm::SIGNATURE_ALGORITHM_ECDSA_P256_SHA256.into())) }) { return Some(Self::LEGACY_ALGORITHM_JSON_LABEL_P256); }
        if value == &(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::CryptoAlgorithmIdentifier { algorithm: Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier::Algorithm::Signature(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::SignatureAlgorithm::SIGNATURE_ALGORITHM_ECDSA_SECP256K1_SHA256.into())) }) { return Some(Self::LEGACY_ALGORITHM_JSON_LABEL_SECP256K1); }
        if value == &(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::CryptoAlgorithmIdentifier { algorithm: Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier::Algorithm::Signature(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::SignatureAlgorithm::SIGNATURE_ALGORITHM_ML_DSA_87.into())) }) { return Some(Self::LEGACY_ALGORITHM_JSON_LABEL_ML_DSA87); }
        if value == &(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::CryptoAlgorithmIdentifier { algorithm: Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier::Algorithm::Kem(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::KemAlgorithm::KEM_ALGORITHM_ML_KEM_768.into())) }) { return Some(Self::LEGACY_ALGORITHM_JSON_LABEL_ML_KEM768); }
        if value == &(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::CryptoAlgorithmIdentifier { algorithm: Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier::Algorithm::Kem(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::KemAlgorithm::KEM_ALGORITHM_ML_KEM_1024.into())) }) { return Some(Self::LEGACY_ALGORITHM_JSON_LABEL_ML_KEM1024); }
        if value == &(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::CryptoAlgorithmIdentifier { algorithm: Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier::Algorithm::Signature(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::SignatureAlgorithm::SIGNATURE_ALGORITHM_SLH_DSA_SHA2_128S.into())) }) { return Some(Self::LEGACY_ALGORITHM_JSON_LABEL_SLH_DSA_SHA2_128S); }
        if value == &(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::CryptoAlgorithmIdentifier { algorithm: Some(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier::Algorithm::Signature(::reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::SignatureAlgorithm::SIGNATURE_ALGORITHM_SLH_DSA_SHA2_256S.into())) }) { return Some(Self::LEGACY_ALGORITHM_JSON_LABEL_SLH_DSA_SHA2_256S); }
        None
    }
}

impl crate::legacy_wire_value::LegacyWireValue
    for crate::generated::legacy_token_status::TokenStatusBits
{
    const TYPE_NAME: &'static str = "TokenStatusBits";
    const NAMES: &'static [&'static str] = &["One", "Two", "Four", "Eight"];
    const LABELS: &'static [(Self, &'static str, u32)] = &[
        (Self::TOKEN_STATUS_BITS_ONE, "One", 0),
        (Self::TOKEN_STATUS_BITS_TWO, "Two", 1),
        (Self::TOKEN_STATUS_BITS_FOUR, "Four", 2),
        (Self::TOKEN_STATUS_BITS_EIGHT, "Eight", 3),
    ];
}
impl crate::generated::legacy_token_status::TokenStatusBits {
    /// Established legacy JSON spelling declared by the schema.
    pub const TOKEN_STATUS_BITS_ONE_JSON_NAME: &'static str = "One";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const TOKEN_STATUS_BITS_ONE_SERDE_INDEX: u32 = 0;
    /// Established legacy JSON spelling declared by the schema.
    pub const TOKEN_STATUS_BITS_TWO_JSON_NAME: &'static str = "Two";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const TOKEN_STATUS_BITS_TWO_SERDE_INDEX: u32 = 1;
    /// Established legacy JSON spelling declared by the schema.
    pub const TOKEN_STATUS_BITS_FOUR_JSON_NAME: &'static str = "Four";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const TOKEN_STATUS_BITS_FOUR_SERDE_INDEX: u32 = 2;
    /// Established legacy JSON spelling declared by the schema.
    pub const TOKEN_STATUS_BITS_EIGHT_JSON_NAME: &'static str = "Eight";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const TOKEN_STATUS_BITS_EIGHT_SERDE_INDEX: u32 = 3;
    /// Resolve an exact legacy label without allocating or accepting unknown values.
    pub fn from_legacy_json_name(value: &str) -> Option<Self> {
        crate::legacy_wire_value::parse(value)
    }
    /// Borrow the legacy spelling of a supported enum value.
    pub fn legacy_json_name(self) -> Option<&'static str> {
        crate::legacy_wire_value::name(self)
    }
    /// Serialize through the schema's legacy JSON projection.
    pub fn serialize_legacy<S: ::serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        crate::legacy_wire_value::serialize(self, serializer)
    }
    /// Decode the established enum admission shape without retaining untrusted labels.
    pub fn deserialize_legacy<'de, D: ::serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        crate::legacy_wire_value::deserialize(deserializer)
    }
}

impl crate::legacy_wire_value::LegacyWireValue
    for crate::generated::legacy_revocation::SoftFailMode
{
    const TYPE_NAME: &'static str = "SoftFailMode";
    const NAMES: &'static [&'static str] = &["Strict", "FallbackOnUnavailable", "Fallback"];
    const LABELS: &'static [(Self, &'static str, u32)] = &[
        (Self::SOFT_FAIL_MODE_STRICT, "Strict", 0),
        (
            Self::SOFT_FAIL_MODE_FALLBACK_ON_UNAVAILABLE,
            "FallbackOnUnavailable",
            1,
        ),
        (Self::SOFT_FAIL_MODE_FALLBACK, "Fallback", 2),
    ];
}
impl crate::generated::legacy_revocation::SoftFailMode {
    /// Established legacy JSON spelling declared by the schema.
    pub const SOFT_FAIL_MODE_STRICT_JSON_NAME: &'static str = "Strict";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const SOFT_FAIL_MODE_STRICT_SERDE_INDEX: u32 = 0;
    /// Established legacy JSON spelling declared by the schema.
    pub const SOFT_FAIL_MODE_FALLBACK_ON_UNAVAILABLE_JSON_NAME: &'static str =
        "FallbackOnUnavailable";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const SOFT_FAIL_MODE_FALLBACK_ON_UNAVAILABLE_SERDE_INDEX: u32 = 1;
    /// Established legacy JSON spelling declared by the schema.
    pub const SOFT_FAIL_MODE_FALLBACK_JSON_NAME: &'static str = "Fallback";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const SOFT_FAIL_MODE_FALLBACK_SERDE_INDEX: u32 = 2;
    /// Resolve an exact legacy label without allocating or accepting unknown values.
    pub fn from_legacy_json_name(value: &str) -> Option<Self> {
        crate::legacy_wire_value::parse(value)
    }
    /// Borrow the legacy spelling of a supported enum value.
    pub fn legacy_json_name(self) -> Option<&'static str> {
        crate::legacy_wire_value::name(self)
    }
    /// Serialize through the schema's legacy JSON projection.
    pub fn serialize_legacy<S: ::serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        crate::legacy_wire_value::serialize(self, serializer)
    }
    /// Decode the established enum admission shape without retaining untrusted labels.
    pub fn deserialize_legacy<'de, D: ::serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        crate::legacy_wire_value::deserialize(deserializer)
    }
}

impl crate::legacy_wire_value::LegacyWireValue
    for crate::generated::legacy_revocation::RevocationSource
{
    const TYPE_NAME: &'static str = "RevocationSource";
    const NAMES: &'static [&'static str] = &["Ocsp", "Crl", "StatusList"];
    const LABELS: &'static [(Self, &'static str, u32)] = &[
        (Self::REVOCATION_SOURCE_OCSP, "Ocsp", 0),
        (Self::REVOCATION_SOURCE_CRL, "Crl", 1),
        (Self::REVOCATION_SOURCE_STATUS_LIST, "StatusList", 2),
    ];
}
impl crate::generated::legacy_revocation::RevocationSource {
    /// Established legacy JSON spelling declared by the schema.
    pub const REVOCATION_SOURCE_OCSP_JSON_NAME: &'static str = "Ocsp";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const REVOCATION_SOURCE_OCSP_SERDE_INDEX: u32 = 0;
    /// Established legacy JSON spelling declared by the schema.
    pub const REVOCATION_SOURCE_CRL_JSON_NAME: &'static str = "Crl";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const REVOCATION_SOURCE_CRL_SERDE_INDEX: u32 = 1;
    /// Established legacy JSON spelling declared by the schema.
    pub const REVOCATION_SOURCE_STATUS_LIST_JSON_NAME: &'static str = "StatusList";
    /// Stable unit-variant ordinal of the legacy Serde projection.
    pub const REVOCATION_SOURCE_STATUS_LIST_SERDE_INDEX: u32 = 2;
    /// Resolve an exact legacy label without allocating or accepting unknown values.
    pub fn from_legacy_json_name(value: &str) -> Option<Self> {
        crate::legacy_wire_value::parse(value)
    }
    /// Borrow the legacy spelling of a supported enum value.
    pub fn legacy_json_name(self) -> Option<&'static str> {
        crate::legacy_wire_value::name(self)
    }
    /// Serialize through the schema's legacy JSON projection.
    pub fn serialize_legacy<S: ::serde::Serializer>(
        &self,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        crate::legacy_wire_value::serialize(self, serializer)
    }
    /// Decode the established enum admission shape without retaining untrusted labels.
    pub fn deserialize_legacy<'de, D: ::serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        crate::legacy_wire_value::deserialize(deserializer)
    }
}
