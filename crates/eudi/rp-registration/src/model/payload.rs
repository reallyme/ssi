// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{BoundedText, WalletRelyingParty};
#[cfg(any(feature = "native", feature = "wasm"))]
use crate::{RegistrationError, RegistrationErrorReason};

include!("generated/payload_result_api.rs");

include!("generated/payload_methods_api.rs");

impl RegistryPagination {
    fn next_cursor_impl(&self) -> Option<&str> {
        self.next_cursor.as_ref().map(BoundedText::expose)
    }

    const fn has_next_page_impl(&self) -> bool {
        self.has_next_page
    }

    #[cfg(any(feature = "native", feature = "wasm"))]
    pub(crate) fn try_new(
        next_cursor: Option<&str>,
        has_next_page: bool,
    ) -> Result<Self, RegistrationError> {
        if has_next_page != next_cursor.is_some() {
            return Err(RegistrationError::from_reason(
                RegistrationErrorReason::SemanticBindingMismatch,
            ));
        }
        Ok(Self {
            next_cursor: next_cursor.map(BoundedText::try_new).transpose()?,
            has_next_page,
        })
    }
}

include!("generated/payload_models_api.rs");

impl LocalizedText {
    fn language_impl(&self) -> &str {
        self.lang.expose()
    }

    fn content_impl(&self) -> &str {
        self.content.expose()
    }
}

impl ProvidedAttestation {
    fn format_impl(&self) -> &str {
        self.format.expose()
    }

    fn kind_impl(&self) -> &str {
        self.kind.expose()
    }
}

impl SupervisoryAuthority {
    fn country_impl(&self) -> &str {
        self.country.expose()
    }

    fn name_impl(&self) -> &str {
        self.name.expose()
    }

    fn email_impl(&self) -> &[BoundedText] {
        &self.email
    }

    fn form_uri_impl(&self) -> &[BoundedText] {
        &self.form_uri
    }

    fn phone_impl(&self) -> &[BoundedText] {
        &self.phone
    }
}

impl PolicyReference {
    fn policy_uri_impl(&self) -> &str {
        self.policy_uri.expose()
    }

    fn kind_impl(&self) -> &str {
        self.kind.expose()
    }
}

impl ClaimPath {
    fn path_impl(&self) -> &str {
        self.path.expose()
    }
}

impl DcSdJwtMetadata {
    fn vct_values_impl(&self) -> &[BoundedText] {
        &self.vct_values
    }
}

impl MsoMdocMetadata {
    fn doctype_value_impl(&self) -> &str {
        self.doctype_value.expose()
    }
}

impl Zeroize for CredentialMetadata {
    fn zeroize(&mut self) {
        match self {
            Self::DcSdJwt(value) => value.zeroize(),
            Self::MsoMdoc(value) => value.zeroize(),
        }
    }
}
