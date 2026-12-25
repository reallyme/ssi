// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{BoundedText, CredentialRequest, LocalizedText, PolicyReference};

include!("generated/describe_intended_use_models_api.rs");

include!("generated/describe_intended_use_methods_api.rs");

impl IntendedUse {
    fn purpose_impl(&self) -> &[LocalizedText] {
        &self.purpose
    }

    fn privacy_policy_impl(&self) -> &[PolicyReference] {
        &self.privacy_policy
    }

    fn intended_use_identifier_impl(&self) -> &str {
        self.intended_use_identifier.expose()
    }

    fn created_at_impl(&self) -> Option<&str> {
        self.created_at.as_ref().map(BoundedText::expose)
    }

    fn revoked_at_impl(&self) -> Option<&str> {
        self.revoked_at.as_ref().map(BoundedText::expose)
    }

    fn credentials_impl(&self) -> &[CredentialRequest] {
        &self.credentials
    }
}
