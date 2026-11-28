// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::unwrap_used)]

use super::{encode_bounded, encode_bounded_with_limit};
use crate::{MdocEnvelopeError, MdocInvalidInputReason};
use ciborium::value::Value;

fn assert_legacy_bytes(value: &Value) {
    let mut legacy = Vec::new();
    ciborium::ser::into_writer(value, &mut legacy).unwrap();
    let encoded = encode_bounded(value).unwrap();
    assert_eq!(encoded.as_slice(), legacy.as_slice());
}

#[test]
fn ordered_tagged_values_and_integer_boundaries_retain_their_bytes() {
    for argument in [
        0,
        23,
        24,
        255,
        256,
        65_535,
        65_536,
        u32::MAX.into(),
        u64::MAX,
    ] {
        assert_legacy_bytes(&Value::Integer(argument.into()));
        let negative = i128::from(argument)
            .checked_add(1)
            .unwrap()
            .checked_neg()
            .unwrap();
        assert_legacy_bytes(&Value::Integer(negative.try_into().unwrap()));
    }
    assert_legacy_bytes(&Value::Map(vec![
        (
            Value::Text("z".into()),
            Value::Tag(24, Box::new(Value::Bytes(vec![0xa0]))),
        ),
        (
            Value::Text("a".into()),
            Value::Array(vec![
                Value::Null,
                Value::Bool(true),
                Value::Text("é".into()),
            ]),
        ),
    ]));
}

#[test]
fn float_width_sign_and_nan_payload_match_the_legacy_writer() {
    for bits in [
        0,
        1,
        0x8000_0000_0000_0000,
        0x3ff0_0000_0000_0000,
        0x7ff0_0000_0000_0000,
        0xfff0_0000_0000_0000,
        0x7ff0_0400_0000_0000,
        0x7ff8_0000_0000_0000,
        0x7ff8_0400_0000_0000,
        0xfff0_0400_0000_0000,
        0x7ff0_0000_0000_0001,
    ] {
        assert_legacy_bytes(&Value::Float(f64::from_bits(bits)));
    }
    // Exercise raw IEEE layouts without letting numeric operations quiet NaNs.
    let mut state = 0x91ab_3024_7c85_e6d0_u64;
    for _ in 0..4096 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        assert_legacy_bytes(&Value::Float(f64::from_bits(state)));
    }
}

#[test]
fn bounded_projection_fails_closed_after_earlier_identifying_fields() {
    let limit_error =
        MdocEnvelopeError::InvalidInput(MdocInvalidInputReason::MsoStatusExtensionTooLong);
    let value = Value::Array(vec![
        Value::Text("earlier-field".into()),
        Value::Bytes(vec![1; 64]),
    ]);
    assert_eq!(
        encode_bounded_with_limit(&value, 32, limit_error).err(),
        Some(limit_error)
    );
    let duplicate = Value::Map(vec![(1.into(), 2.into()), (1.into(), 3.into())]);
    let error = encode_bounded(&duplicate).err().unwrap();
    assert_eq!(
        reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(error),
        MdocEnvelopeError::Cbor.into(),
    );
    assert!(matches!(error, MdocEnvelopeError::Upstream(_)));
    fn guarded<T: zeroize::ZeroizeOnDrop>() {}
    guarded::<reallyme_codec_proto::generated::proto::reallyme::codec::v1::CodecGeneralCborValue>();
}
