// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

use crate::DidEbsiRegistryProviderError;

impl From<DidEbsiRegistryProviderError> for IdentityCoreErrorReason {
    fn from(error: DidEbsiRegistryProviderError) -> Self {
        // Reuse the established registry boundary interpretation, including
        // its deliberate normalization of authorization and transport failures.
        crate::registry::map_provider_error(error).into()
    }
}
