// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::generated::proto::identity::trust::v1::GeneralNameSyntaxErrorReason;
use crate::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

impl From<GeneralNameSyntaxErrorReason> for IdentityCoreErrorReason {
    fn from(error: GeneralNameSyntaxErrorReason) -> Self {
        match error {
            GeneralNameSyntaxErrorReason::InputTooLarge => {
                Self::IDENTITY_CORE_ERROR_REASON_X509_GENERAL_NAME_INPUT_TOO_LARGE
            }
            GeneralNameSyntaxErrorReason::InvalidUri => {
                Self::IDENTITY_CORE_ERROR_REASON_X509_GENERAL_NAME_INVALID_URI
            }
            GeneralNameSyntaxErrorReason::InvalidMailbox => {
                Self::IDENTITY_CORE_ERROR_REASON_X509_GENERAL_NAME_INVALID_MAILBOX
            }
            GeneralNameSyntaxErrorReason::UnsupportedAddressLiteral => {
                Self::IDENTITY_CORE_ERROR_REASON_X509_GENERAL_NAME_UNSUPPORTED_ADDRESS_LITERAL
            }
            GeneralNameSyntaxErrorReason::InvalidUriAuthority => {
                Self::IDENTITY_CORE_ERROR_REASON_X509_GENERAL_NAME_INVALID_URI_AUTHORITY
            }
            GeneralNameSyntaxErrorReason::Unspecified => {
                Self::IDENTITY_CORE_ERROR_REASON_UNSPECIFIED
            }
        }
    }
}
