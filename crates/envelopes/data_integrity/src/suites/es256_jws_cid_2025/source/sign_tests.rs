// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{sign_es256_jws_cid_2025, Es256JwsCid2025Error};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;

#[test]
fn signing_failures_have_a_distinct_typed_reason() {
    for key in [
        [].as_slice(),
        [0; 31].as_slice(),
        [0; 32].as_slice(),
        [0; 33].as_slice(),
    ] {
        let error =
            sign_es256_jws_cid_2025("bafy-test", key, "did:me:test#key", "2026-01-01T00:00:00Z")
                .err();
        assert_eq!(
            (error).map(IdentityReason::from),
            Some(IdentityReason::from(Es256JwsCid2025Error::SignFailed))
        );
        let expected: reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError = reallyme_ssi_proto::upstream_failure::UpstreamFailure::jose(
            reallyme_ssi_proto::upstream_failure::JoseErrorReason::JOSE_ERROR_REASON_JWS_SIGN_FAILED,
            IdentityReason::from(Es256JwsCid2025Error::SignFailed),
        ).into();
        assert_eq!(error.map(reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError::from), Some(expected));
    }
}
