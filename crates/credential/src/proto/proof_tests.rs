// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{EnumValue, Enumeration};
use buffa_types::sensitive::Timestamp;
use reallyme_credential_status::StatusPurpose;
use reallyme_ssi_proto::generated::proto::identity::credential::v1 as credential_pb;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;

use super::{credential_status_from_proto, sha256_from_slice, timestamp_from_proto};
use crate::{CredentialError, CredentialProtoField, CredentialProtoReason};

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(34)]
fn protobuf_status_preserves_identity_index_and_purpose() {
    let id: [u8; 32] = kani::any();
    let index: u64 = kani::any();
    let purpose: i32 = kani::any();
    let proto = credential_pb::CredentialStatus {
        status_list_url: "list".into(),
        status_list_id: id.to_vec().into(),
        status_list_index: index,
        purpose: EnumValue::from(purpose),
    };
    let result = credential_status_from_proto(&proto);
    let revocation = credential_pb::StatusPurpose::Revocation.to_i32();
    let suspension = credential_pb::StatusPurpose::Suspension.to_i32();
    let expected = if purpose == revocation {
        Some(StatusPurpose::Revocation)
    } else if purpose == suspension {
        Some(StatusPurpose::Suspension)
    } else {
        None
    };
    match result {
        Ok(status) => {
            assert_eq!(status.status_list_id, id);
            assert_eq!(status.status_list_url, proto.status_list_url.as_ref());
            assert_eq!(status.status_list_index, index);
            assert_eq!(Some(status.purpose), expected);
            kani::cover!(status.purpose == StatusPurpose::Revocation && index == u64::MAX);
            kani::cover!(status.purpose == StatusPurpose::Suspension);
        }
        Err(error) => {
            assert!(expected.is_none());
            assert_eq!(
                IdentityReason::from(error),
                IdentityReason::from(CredentialError::Proto(CredentialProtoReason::InvalidEnum(
                    CredentialProtoField::StatusPurpose
                )))
            );
            kani::cover!(purpose == 0);
            kani::cover!(purpose < 0);
        }
    }
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
fn protobuf_status_digest_length_must_match_exactly() {
    // Length rejection is independent of the bytes. Exercise the same
    // conversion the adapter uses before it interprets the status purpose.
    let bytes = [0_u8; 33];
    let len: usize = kani::any();
    kani::assume(len <= bytes.len() && len != 32);
    let result = sha256_from_slice(
        bytes.get(..len).expect("length constrained to the fixture"),
        CredentialProtoField::FixedBytes,
    );
    assert_eq!(
        (result).err().map(IdentityReason::from),
        Some(IdentityReason::from(CredentialError::Proto(
            CredentialProtoReason::InvalidFixedBytes(CredentialProtoField::FixedBytes)
        )))
    );
    kani::cover!(len == 0);
    kani::cover!(len == 31);
    kani::cover!(len == 33);
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
fn protobuf_timestamp_rejects_fractional_values_without_truncation() {
    let timestamp = Timestamp {
        seconds: kani::any(),
        nanos: kani::any(),
    };
    let field = if kani::any() {
        CredentialProtoField::ValidFrom
    } else {
        CredentialProtoField::ValidUntil
    };
    let result = timestamp_from_proto(&timestamp, field);
    if timestamp.nanos == 0 {
        assert_eq!(result, Ok(timestamp.seconds));
    } else {
        assert_eq!(
            (result).err().map(IdentityReason::from),
            Some(IdentityReason::from(CredentialError::Proto(
                CredentialProtoReason::InvalidTimestamp(field)
            )))
        );
    }
    kani::cover!(result == Ok(i64::MAX) && field == CredentialProtoField::ValidUntil);
    kani::cover!(result.is_err() && timestamp.nanos < 0);
    kani::cover!(
        result.is_err() && timestamp.nanos > 0 && field == CredentialProtoField::ValidFrom
    );
}
