// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Host boundaries for credential issuance and authoritative lifecycle changes.

use reallyme_credential_claims::CredentialAlgorithm;

use crate::CredentialStatus;

include!("generated/issue_provider_models_api.rs");

include!("generated/issue_provider_providers_api.rs");
