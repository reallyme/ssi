// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::forwarding::ProtobufForwardingError;

use reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

impl From<ProtobufForwardingError> for IdentityCoreErrorReason {
    fn from(error: ProtobufForwardingError) -> Self {
        match error {
            ProtobufForwardingError::ResourceLimit => {
                Self::IDENTITY_CORE_ERROR_REASON_PROTOBUF_FORWARDING_RESOURCE_LIMIT
            }
            ProtobufForwardingError::InvalidWire => {
                Self::IDENTITY_CORE_ERROR_REASON_PROTOBUF_FORWARDING_INVALID_WIRE
            }
            ProtobufForwardingError::Allocation => {
                Self::IDENTITY_CORE_ERROR_REASON_PROTOBUF_FORWARDING_ALLOCATION
            }
        }
    }
}

impl From<ProtobufForwardingError> for IdentityStackError {
    fn from(error: ProtobufForwardingError) -> Self {
        IdentityCoreErrorReason::from(error).into()
    }
}
