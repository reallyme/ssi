// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::WebDeliveryError;
use reallyme_ssi_proto::generated::legacy_wallet_delivery::{
    LegacyGoogleWalletHeader, LegacyGoogleWalletObject, LegacyGoogleWalletTextModule,
};

use super::{GoogleWalletObject, Header, TextModule};

impl From<&GoogleWalletObject> for LegacyGoogleWalletObject {
    fn from(object: &GoogleWalletObject) -> Self {
        Self {
            id: object.id.clone().into(),
            class_id: object.class_id.clone().into(),
            state: object.state.clone().into(),
            header: LegacyGoogleWalletHeader::from(&object.header).into(),
            text_modules: object.text_modules.iter().map(Into::into).collect(),
        }
    }
}

impl TryFrom<&LegacyGoogleWalletObject> for GoogleWalletObject {
    type Error = WebDeliveryError;

    fn try_from(value: &LegacyGoogleWalletObject) -> Result<Self, Self::Error> {
        let header = value
            .header
            .as_option()
            .ok_or(WebDeliveryError::InvalidPayload)?;
        Ok(Self {
            id: value.id.as_ref().to_owned(),
            class_id: value.class_id.as_ref().to_owned(),
            state: value.state.as_ref().to_owned(),
            header: header.into(),
            text_modules: value.text_modules.iter().map(Into::into).collect(),
        })
    }
}

impl From<&Header> for LegacyGoogleWalletHeader {
    fn from(header: &Header) -> Self {
        Self {
            title: header.title.clone().into(),
            subtitle: header.subtitle.clone().map(Into::into),
        }
    }
}

impl From<&LegacyGoogleWalletHeader> for Header {
    fn from(header: &LegacyGoogleWalletHeader) -> Self {
        Self {
            title: header.title.as_ref().to_owned(),
            subtitle: header.subtitle.as_deref().map(str::to_owned),
        }
    }
}

impl From<&TextModule> for LegacyGoogleWalletTextModule {
    fn from(module: &TextModule) -> Self {
        Self {
            id: module.id.clone().into(),
            header: module.header.clone().into(),
            body: module.body.clone().into(),
        }
    }
}

impl From<&LegacyGoogleWalletTextModule> for TextModule {
    fn from(module: &LegacyGoogleWalletTextModule) -> Self {
        Self {
            id: module.id.as_ref().to_owned(),
            header: module.header.as_ref().to_owned(),
            body: module.body.as_ref().to_owned(),
        }
    }
}

impl TryFrom<&str> for GoogleWalletObject {
    type Error = WebDeliveryError;

    fn try_from(json: &str) -> Result<Self, Self::Error> {
        // A missing message field is representable in the wire type. Require
        // the header before returning a usable Wallet object.
        let wire: LegacyGoogleWalletObject = buffa::DecodeOptions::new()
            .decode_json_from_slice(json.as_bytes())
            .map_err(|_| WebDeliveryError::InvalidPayload)?;
        Self::try_from(&wire)
    }
}
