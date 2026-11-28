// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError;
use reallyme_ssi_proto::upstream_failure::{JoseErrorReason, StackErrorSource, UpstreamFailure};

use super::{invalid_jws_signature, CompactJwsVerificationErrorReason};

#[test]
fn compact_verifier_retains_distinct_jose_reasons() {
    for reason in [
        JoseErrorReason::JOSE_ERROR_REASON_COMMON_INVALID_COMPACT,
        JoseErrorReason::JOSE_ERROR_REASON_JWS_BAD_RAW_SIGNATURE,
        JoseErrorReason::JOSE_ERROR_REASON_JWS_INVALID_SIGNATURE,
    ] {
        let backend = invalid_jws_signature(reason);
        assert_eq!(
            backend.reason(),
            CompactJwsVerificationErrorReason::InvalidSignature
        );
        let expected = UpstreamFailure::jose(
            reason,
            reallyme_trust_jades::JadesErrorReason::InvalidSignature.into(),
        );
        assert_eq!(backend.upstream_failure(), Some(expected));
        let original: IdentityStackError = expected.into();
        assert_eq!(
            backend.upstream_failure().map(IdentityStackError::from),
            Some(original)
        );
    }
}
