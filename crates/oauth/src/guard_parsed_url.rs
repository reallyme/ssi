// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{OauthError, OauthResult, Reason};

/// Own a successful parse until validation finishes. Consuming the URL into
/// its original string allocation lets the owner wipe identifying paths on
/// both successful validation and policy rejection, without re-encoding them.
pub(crate) struct ParsedUrlOwner(Option<Url>);

impl ParsedUrlOwner {
    pub(crate) fn parse(value: &str) -> OauthResult<Self> {
        Url::parse(value)
            .map(|url| Self(Some(url)))
            .map_err(|_| OauthError::new(Reason::InvalidUrl))
    }

    pub(crate) fn as_url(&self) -> OauthResult<&Url> {
        self.0
            .as_ref()
            .ok_or_else(|| OauthError::new(Reason::InvalidUrl))
    }
}

impl Zeroize for ParsedUrlOwner {
    fn zeroize(&mut self) {
        if let Some(url) = self.0.take() {
            let mut serialized = String::from(url);
            serialized.zeroize();
        }
    }
}

impl Drop for ParsedUrlOwner {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ParsedUrlOwner {}
