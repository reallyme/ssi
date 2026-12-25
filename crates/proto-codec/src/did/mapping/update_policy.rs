// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_did_types::UpdatePolicy as JsonPolicy;
use reallyme_ssi_proto::generated::proto::meid::did::v1::UpdatePolicy as PbPolicy;

include!("generated/update_policy_operations_api.rs");

fn policy_to_proto_impl(p: &JsonPolicy) -> PbPolicy {
    PbPolicy {
        allowed_verification_methods: p
            .allowed_verification_methods
            .iter()
            .cloned()
            .map(Into::into)
            .collect(),
        threshold: p.threshold,
    }
}

fn update_policy_from_proto_impl(p: &PbPolicy) -> JsonPolicy {
    JsonPolicy {
        allowed_verification_methods: p
            .allowed_verification_methods
            .iter()
            .map(|text| text.as_ref().to_owned())
            .collect(),
        threshold: p.threshold,
    }
}
