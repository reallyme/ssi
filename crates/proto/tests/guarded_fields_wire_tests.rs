// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wire and failure-path checks for the migrated generated owners.

#![cfg(feature = "generated")]
#![allow(clippy::expect_used)]

use buffa::{DecodeOptions, Message};
use reallyme_ssi_proto::generated::proto::identity::{
    audit::v1 as audit, credential::v1 as credential, eudi::v1 as eudi, status::v1 as status,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{collections::BTreeMap, fmt::Debug, fmt::Write};
use zeroize::ZeroizeOnDrop;

#[derive(Deserialize)]
struct WireFixture {
    protobuf_hex: String,
    proto_json: String,
}

fn compare_wire<T: Message + Serialize + DeserializeOwned + ZeroizeOnDrop>(fixture: &WireFixture) {
    let decoded: T = serde_json::from_str(&fixture.proto_json).expect("baseline JSON decodes");
    let wire = decoded.encode_to_vec();
    let mut hex = String::new();
    for byte in &wire {
        write!(hex, "{byte:02x}").expect("String accepts hex");
    }
    assert_eq!(hex, fixture.protobuf_hex);
    let round_trip: T = DecodeOptions::new()
        .reject_unknown_fields()
        .decode_from_slice(&wire)
        .expect("baseline binary protobuf decodes");
    assert_eq!(
        serde_json::to_string(&round_trip).expect("ProtoJSON encodes"),
        fixture.proto_json,
    );
}

#[test]
fn migrated_messages_match_baseline_binary_and_protojson() {
    // Binary fixtures predate the guards. The credential JSON uses the v1
    // issuer and credential-subject identifier names.
    let fixtures: BTreeMap<String, WireFixture> =
        serde_json::from_str(include_str!("fixtures/guarded-fields-wire.json"))
            .expect("baseline wire fixtures parse");
    let fixture = |name| fixtures.get(name).expect("fixture exists");
    compare_wire::<audit::QeaaCompliance>(fixture("audit"));
    compare_wire::<credential::CredentialEnvelope>(fixture("credential"));
    compare_wire::<eudi::EudiCatalogueDocument>(fixture("catalogue"));
    compare_wire::<eudi::EudiNaturalPersonPidFacts>(fixture("natural_person"));
    compare_wire::<eudi::EudiLegalPersonPidFacts>(fixture("legal_person"));
    compare_wire::<eudi::EudiPidIssuanceAuthorizationFacts>(fixture("authorization"));
    compare_wire::<eudi::EudiPidAllocationFacts>(fixture("allocation"));
    compare_wire::<eudi::EudiPidRevocationFacts>(fixture("revocation"));
    compare_wire::<status::StatusList>(fixture("status"));
}

fn reject_late_failure<T: Message + DeserializeOwned + Debug + PartialEq + ZeroizeOnDrop>(
    valid: &str,
    invalid: &str,
) {
    let mut message: T = serde_json::from_str(valid).expect("valid protected field decodes");
    let mut wire = message.encode_to_vec();
    assert!(!wire.is_empty());
    // A complete field is followed by a tag whose length is missing. This
    // exercises both failed fresh decoding and cleanup of an existing owner.
    wire.push(0x0a);
    let options = DecodeOptions::new()
        .reject_unknown_fields()
        .clear_on_merge_error();
    assert!(options.decode_from_slice::<T>(&wire).is_err());
    assert!(options.merge_from_slice(&mut message, &wire).is_err());
    assert_eq!(message, T::default());

    assert!(serde_json::from_str::<T>(invalid).is_err());
}

#[test]
fn malformed_binary_and_json_fail_after_reading_protected_fields() {
    reject_late_failure::<audit::QeaaCompliance>(
        r#"{"qtsp":{"tspName":"synthetic"}}"#,
        r#"{"qtsp":{"tspName":"synthetic","tspId":[]}}"#,
    );
    reject_late_failure::<credential::CredentialEnvelope>(
        r#"{"profileId":"synthetic"}"#,
        r#"{"profileId":"synthetic","validFrom":"bad timestamp"}"#,
    );
    reject_late_failure::<eudi::EudiNaturalPersonPidFacts>(
        r#"{"claims":{"familyName":"synthetic"}}"#,
        r#"{"claims":{"familyName":"synthetic","birthDate":{"month":"bad"}}}"#,
    );
    reject_late_failure::<eudi::EudiCatalogueDocument>(
        r#"{"json":"AQID"}"#,
        r#"{"json":"AQID","kind":[]}"#,
    );
    reject_late_failure::<status::StatusList>(
        r#"{"issuerDid":"did:example:synthetic"}"#,
        r#"{"issuerDid":"did:example:synthetic","nextUpdate":"bad timestamp"}"#,
    );
}
