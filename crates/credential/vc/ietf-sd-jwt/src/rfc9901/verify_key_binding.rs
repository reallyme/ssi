// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

include!("generated/verify_key_binding_result_api.rs");

impl fmt::Debug for KbJwtBuildParams<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("KbJwtBuildParams([REDACTED])")
    }
}

impl fmt::Debug for KbJwtVerifyParams<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("KbJwtVerifyParams([REDACTED])")
    }
}

include!("generated/verify_key_binding_models_api.rs");

include!("generated/verify_key_binding_methods_api.rs");

impl VerifiedRfc9901 {
    const fn payload_impl(&self) -> &LegacyJsonValue {
        &self.payload
    }

    const fn resolved_payload_impl(&self) -> &LegacyJsonValue {
        &self.resolved_payload
    }

    fn provided_disclosures_impl(&self) -> &[LegacyJsonValue] {
        &self.provided_disclosures
    }
}

impl fmt::Debug for VerifiedRfc9901 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VerifiedRfc9901([REDACTED])")
    }
}

impl Zeroize for VerifiedRfc9901 {
    fn zeroize(&mut self) {
        zeroize_json_value(&mut self.payload);
        zeroize_json_value(&mut self.resolved_payload);
        for disclosure in &mut self.provided_disclosures {
            zeroize_json_value(disclosure);
        }
        self.provided_disclosures.clear();
    }
}

impl Drop for VerifiedRfc9901 {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for VerifiedRfc9901 {}
