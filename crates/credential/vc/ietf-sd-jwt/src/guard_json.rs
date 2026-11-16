// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Cleanup owners for compatibility views, not additional wire representations.

use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::sensitive::{zeroize_json_map, zeroize_json_value};

pub(crate) struct JsonValueOwner(Value);
impl JsonValueOwner {
    pub(crate) fn new(value: Value) -> Self {
        Self(value)
    }
    pub(crate) fn take(&mut self) -> Value {
        core::mem::take(&mut self.0)
    }
}
impl core::ops::Deref for JsonValueOwner {
    type Target = Value;
    fn deref(&self) -> &Value {
        &self.0
    }
}
impl core::ops::DerefMut for JsonValueOwner {
    fn deref_mut(&mut self) -> &mut Value {
        &mut self.0
    }
}
impl Zeroize for JsonValueOwner {
    fn zeroize(&mut self) {
        zeroize_json_value(&mut self.0);
    }
}
impl Drop for JsonValueOwner {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for JsonValueOwner {}

pub(crate) struct JsonObjectOwner(Map<String, Value>);
impl JsonObjectOwner {
    pub(crate) fn new() -> Self {
        Self(Map::new())
    }
    pub(crate) fn into_value(mut self) -> JsonValueOwner {
        JsonValueOwner::new(Value::Object(core::mem::take(&mut self.0)))
    }
}
impl core::ops::Deref for JsonObjectOwner {
    type Target = Map<String, Value>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl core::ops::DerefMut for JsonObjectOwner {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
impl Zeroize for JsonObjectOwner {
    fn zeroize(&mut self) {
        zeroize_json_map(&mut self.0);
    }
}
impl Drop for JsonObjectOwner {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for JsonObjectOwner {}

pub(crate) struct StringSetOwner(BTreeSet<String>);
impl StringSetOwner {
    pub(crate) fn new() -> Self {
        Self(BTreeSet::new())
    }
}
impl core::ops::Deref for StringSetOwner {
    type Target = BTreeSet<String>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl core::ops::DerefMut for StringSetOwner {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
impl Drop for StringSetOwner {
    fn drop(&mut self) {
        for mut value in core::mem::take(&mut self.0) {
            value.zeroize();
        }
    }
}
impl ZeroizeOnDrop for StringSetOwner {}

pub(crate) struct StringIndexOwner(BTreeMap<String, usize>);
impl StringIndexOwner {
    pub(crate) fn new() -> Self {
        Self(BTreeMap::new())
    }
}
impl core::ops::Deref for StringIndexOwner {
    type Target = BTreeMap<String, usize>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl core::ops::DerefMut for StringIndexOwner {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
impl Drop for StringIndexOwner {
    fn drop(&mut self) {
        for (mut value, _) in core::mem::take(&mut self.0) {
            value.zeroize();
        }
    }
}
impl ZeroizeOnDrop for StringIndexOwner {}
