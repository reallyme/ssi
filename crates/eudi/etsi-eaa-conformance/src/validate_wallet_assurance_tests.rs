// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::identity::eudi::v1::{
    wallet_assurance::Kind, WalletAssurance,
};

use super::{validate_wallet_assurance, WalletAssuranceError, MAX_WALLET_ASSURANCE_EVIDENCE_BYTES};

#[test]
fn admits_distinct_wallet_assurance_choices_and_explicit_none() {
    let none = WalletAssurance::default().with_kind(Kind::None(Box::default()));
    let unit = WalletAssurance::default().with_kind(Kind::WalletUnitAttestation(vec![0x80].into()));
    let instance =
        WalletAssurance::default().with_kind(Kind::WalletInstanceAttestation(vec![0x80].into()));

    assert_eq!(validate_wallet_assurance(&none), Ok(()));
    assert_eq!(validate_wallet_assurance(&unit), Ok(()));
    assert_eq!(validate_wallet_assurance(&instance), Ok(()));
    assert_ne!(none, unit);
    assert_ne!(unit, instance);

    let maximum = WalletAssurance::default().with_kind(Kind::WalletUnitAttestation(
        vec![1; MAX_WALLET_ASSURANCE_EVIDENCE_BYTES].into(),
    ));
    assert_eq!(validate_wallet_assurance(&maximum), Ok(()));
}

#[test]
fn rejects_implicit_none_empty_attestation_and_oversized_wallet_evidence() {
    assert_eq!(
        validate_wallet_assurance(&WalletAssurance::default()),
        Err(WalletAssuranceError::MissingChoice)
    );
    for variant in [
        Kind::WalletUnitAttestation(Vec::new().into()),
        Kind::WalletInstanceAttestation(Vec::new().into()),
    ] {
        assert_eq!(
            validate_wallet_assurance(&WalletAssurance::default().with_kind(variant)),
            Err(WalletAssuranceError::EmptyEvidence)
        );
    }
    let oversized = WalletAssurance::default().with_kind(Kind::WalletInstanceAttestation(
        vec![1; MAX_FIXTURE_WALLET_ASSURANCE_EVIDENCE_BYTES].into(),
    ));
    assert_eq!(
        validate_wallet_assurance(&oversized),
        Err(WalletAssuranceError::EvidenceTooLarge)
    );
}

const MAX_FIXTURE_WALLET_ASSURANCE_EVIDENCE_BYTES: usize = MAX_WALLET_ASSURANCE_EVIDENCE_BYTES + 1;
