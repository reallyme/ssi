// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    bytes_to_base64url, hash_encoded, validate_initial_state, DidIonError, DidIonErrorReason,
};

#[test]
fn nested_suffix_names_do_not_change_commitment_boundaries() -> Result<(), DidIonError> {
    let commitment = hash_encoded(b"key");
    let delta = format!(
        r#"{{"patches":[{{"a":1e-7,"suffixData":{{}}}}],"updateCommitment":"{commitment}"}}"#
    );
    let delta_hash = hash_encoded(delta.as_bytes());
    let suffix = format!(r#"{{"deltaHash":"{delta_hash}","recoveryCommitment":"{commitment}"}}"#);
    let identifier = hash_encoded(suffix.as_bytes());
    let state = format!(r#"{{"delta":{delta},"suffixData":{suffix}}}"#);
    validate_initial_state(&identifier, &bytes_to_base64url(state.as_bytes()))?;

    let tampered = state.replace("1e-7", "2e-7");
    assert_eq!(
        validate_initial_state(&identifier, &bytes_to_base64url(tampered.as_bytes()))
            .err()
            .map(|error| error.reason),
        Some(DidIonErrorReason::DeltaHashMismatch)
    );
    Ok(())
}
