// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! JSON compatibility and ownership for the public DID core attestation.

use identity_core_primitives::validate_json::JsonBoundaryError;
use reallyme_did_core::CoreAttestation;
use reallyme_ssi_proto::generated::legacy_did_attestation::LegacyCoreAttestation;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[test]
fn core_attestation_keeps_legacy_json_bytes_and_wipes_fields() -> Result<(), JsonBoundaryError> {
    fn assert_wiping_owner<T: ZeroizeOnDrop>(_: &T) {}

    let expected = r##"{"algorithm":"Ed25519","verification_method":"#identity-key","signature":"Zml4dHVyZQ"}"##;
    let mut attestation = CoreAttestation::try_from(expected)?;
    assert_eq!(
        serde_json::to_string(&LegacyCoreAttestation::from(&attestation))
            .map_err(|_| JsonBoundaryError::invalid_document())?,
        expected
    );
    assert_eq!(format!("{attestation:?}"), "CoreAttestation([REDACTED])");
    let projection = LegacyCoreAttestation::from(&attestation);
    assert_wiping_owner(&attestation);
    assert_wiping_owner(&projection);
    attestation.zeroize();
    assert!(attestation.algorithm.is_empty());
    assert!(attestation.verification_method.is_empty());
    assert!(attestation.signature.is_empty());
    Ok(())
}

#[test]
fn core_attestation_rejects_invalid_fields_after_reading_identifiers() {
    for input in [
        r#"{"algorithm":"Ed25519","verification_method":"did:me:fixture","signature":null}"#,
        r#"{"algorithm":"Ed25519","verification_method":"did:me:fixture","signature":17}"#,
        r#"{"algorithm":"Ed25519","verification_method":"did:me:fixture","signature":"ok","signature":"duplicate"}"#,
        r#"{"algorithm":"Ed25519","verification_method":"did:me:fixture"}"#,
    ] {
        assert!(matches!(
            CoreAttestation::try_from(input),
            Err(error) if !error.to_string().contains("did:me:fixture")
        ));
    }
}
