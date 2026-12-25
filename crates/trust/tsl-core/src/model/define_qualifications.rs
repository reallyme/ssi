// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

include!("generated/define_qualifications_models_api.rs");

include!("generated/define_qualifications_symbols_api.rs");

include!("generated/define_qualifications_methods_api.rs");

impl TslObjectIdentifier {
    fn parse_impl(value: &str) -> Result<Self, TslObjectIdentifierError> {
        if value.is_empty() || value.len() > MAX_TSL_OBJECT_IDENTIFIER_BYTES {
            return Err(TslObjectIdentifierError::InvalidSyntax);
        }
        let mut arcs = value.split('.');
        let first = arcs.next().ok_or(TslObjectIdentifierError::InvalidSyntax)?;
        let second = arcs.next().ok_or(TslObjectIdentifierError::InvalidSyntax)?;
        if !matches!(first, "0" | "1" | "2")
            || !valid_object_identifier_arc(second)
            || !arcs.all(valid_object_identifier_arc)
        {
            return Err(TslObjectIdentifierError::InvalidSyntax);
        }
        if matches!(first, "0" | "1")
            && second
                .parse::<u32>()
                .map_or(true, |second_arc| second_arc > 39)
        {
            return Err(TslObjectIdentifierError::InvalidSyntax);
        }
        Ok(Self(value.to_owned()))
    }

    fn as_str_impl(&self) -> &str {
        &self.0
    }
}

fn valid_object_identifier_arc(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|character| character.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'))
}

impl core::fmt::Debug for TslObjectIdentifier {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("TslObjectIdentifier(<redacted>)")
    }
}
