// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::legacy_wallet_delivery::{
    LegacyGoogleWalletHeader, LegacyGoogleWalletObject, LegacyGoogleWalletTextModule,
};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

use super::{GoogleWalletObject, Header, TextModule};

impl Serialize for GoogleWalletObject {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        LegacyGoogleWalletObject {
            id: self.id.clone().into(),
            class_id: self.class_id.clone().into(),
            state: self.state.clone().into(),
            header: LegacyGoogleWalletHeader::from(&self.header).into(),
            text_modules: self.text_modules.iter().map(Into::into).collect(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for GoogleWalletObject {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = LegacyGoogleWalletObject::deserialize(deserializer)?;
        let header = value
            .header
            .as_option()
            .ok_or_else(|| de::Error::custom("wallet object header is required"))?;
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

impl Serialize for Header {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        LegacyGoogleWalletHeader::from(self).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Header {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        LegacyGoogleWalletHeader::deserialize(deserializer).map(|header| (&header).into())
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

impl Serialize for TextModule {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        LegacyGoogleWalletTextModule::from(self).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TextModule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        LegacyGoogleWalletTextModule::deserialize(deserializer).map(|module| (&module).into())
    }
}
