// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Configures generated JSON projections for Token and Bitstring Status List credentials.

use super::{SERDE, STATUS_PACKAGE};

pub(super) fn configure(mut config: buffa_build::Config) -> buffa_build::Config {
    for (message, name) in [
        ("LegacyTokenStatusListClaims", "TokenStatusListClaims"),
        ("LegacyTokenStatusListPayload", "TokenStatusListPayload"),
        ("TokenStatusX5cProtectedHeader", "X5cProtectedHeader"),
        (
            "TokenStatusListAggregationDocument",
            "TokenStatusListAggregationDocument",
        ),
    ] {
        config = config.message_attribute(
            format!("{STATUS_PACKAGE}.{message}"),
            format!("{SERDE} #[serde(rename = {name:?})]"),
        );
    }
    for message in [
        "LegacyTokenStatusListPayload",
        "TokenStatusX5cProtectedHeader",
    ] {
        config = config.message_attribute(
            format!("{STATUS_PACKAGE}.{message}"),
            "#[serde(deny_unknown_fields)]",
        );
    }
    for field in [
        "LegacyTokenStatusListClaims.exp",
        "LegacyTokenStatusListClaims.ttl",
        "LegacyTokenStatusListPayload.aggregation_uri",
    ] {
        config = config.field_attribute(
            format!("{STATUS_PACKAGE}.{field}"),
            "#[serde(skip_serializing_if = \"Option::is_none\")]",
        );
    }
    for message in [
        "BitstringVcJwtCredential",
        "BitstringVcJwtStatusEntry",
        "BitstringVcJwtListCredential",
        "BitstringVcJwtListSubject",
    ] {
        config = config.message_attribute(
            format!("{STATUS_PACKAGE}.{message}"),
            format!("{SERDE} #[serde(rename_all = \"camelCase\", deny_unknown_fields)]"),
        );
    }
    for (field, label) in [
        ("BitstringVcJwtCredential.context", "@context"),
        ("BitstringVcJwtCredential.types", "type"),
        ("BitstringVcJwtStatusEntry.entry_type", "type"),
        ("BitstringVcJwtListCredential.context", "@context"),
        ("BitstringVcJwtListCredential.types", "type"),
        ("BitstringVcJwtListSubject.subject_type", "type"),
    ] {
        config = config.field_attribute(
            format!("{STATUS_PACKAGE}.{field}"),
            format!("#[serde(rename = {label:?})]"),
        );
    }
    for field in [
        "BitstringVcJwtCredential.id",
        "BitstringVcJwtStatusEntry.id",
        "BitstringVcJwtStatusEntry.status_size",
        "BitstringVcJwtListSubject.id",
        "BitstringVcJwtListSubject.status_size",
    ] {
        config = config.field_attribute(
            format!("{STATUS_PACKAGE}.{field}"),
            "#[serde(skip_serializing_if = \"Option::is_none\")]",
        );
    }
    config = config.field_attribute(
        format!("{STATUS_PACKAGE}.BitstringVcJwtListSubject.ttl"),
        "#[serde(default, skip_serializing_if = \"Option::is_none\", deserialize_with = \"crate::legacy_present::deserialize_option\")]",
    );
    config.field_attribute(
        format!("{STATUS_PACKAGE}.LegacyTokenStatusListPayload.bits"),
        "#[serde(deserialize_with = \"crate::legacy_status_bits::deserialize\")]",
    )
}
