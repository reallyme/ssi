// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact legacy JSON bytes of the public validated registration records.

use reallyme_eudi_rp_registration::{RegistrationError, WalletRelyingParty};

#[test]
fn validated_registration_retains_the_original_json_bytes() -> Result<(), RegistrationError> {
    let model = WalletRelyingParty::from_json(include_bytes!("vectors/valid-ts5-wrp.json"))?;
    let output = serde_json::to_vec(
        &reallyme_ssi_proto::generated::legacy_registration::LegacyWalletRelyingParty::from(&model),
    )
    .map_err(|_| {
        RegistrationError::Invalid(
            reallyme_eudi_rp_registration::RegistrationErrorReason::SerializationFailed,
        )
    })?;
    let expected = br#"{"tradeName":"Example RP","registryURI":"https://registry.example/wrp","services":[{"serviceTradeName":"Example Service","serviceIdentifier":"service-1","supportURI":"https://rp.example/support","email":"support@rp.example","srvDescription":[[{"lang":"en","content":"Example verification service"}]],"intendedUses":[{"purpose":[{"lang":"en","content":"Verify age"}],"privacyPolicy":[{"policyURI":"https://rp.example/privacy","type":"privacy"}],"intendedUseIdentifier":"age-check","createdAt":"2026-09-17T00:00:00Z","credentials":[{"format":"dc+sd-jwt","meta":{"vct_values":["urn:example:pid"]},"claims":[{"path":"[\"age_over_18\"]"}]}]}],"entitlements":["https://uri.etsi.org/19475/Entitlement/Service_Provider"]}]}"#;
    assert_eq!(output, expected);
    Ok(())
}
