// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_cose::containers::{
    CertificateHeaders, CertificateSelection, CertificateValidator, ContainerError,
    CryptoVerificationKey, SignatureSuite, VerificationKey,
};
use reallyme_cose::iso18013::Iso18013SignatureCurve;
use reallyme_cose::{CoseError, CoseSignatureAlgorithm};
use reallyme_credential_status::{
    verify_identifier_list_cwt_with_x5chain_and_suite,
    verify_token_status_list_cwt_with_x5chain_and_suite, TokenStatusListError,
    TokenStatusListFreshnessPolicy, VerifiedIdentifierList, VerifiedTokenStatusList,
};
use reallyme_crypto::Algorithm;
use std::cell::Cell;
use zeroize::Zeroizing;

pub const NOW: u64 = 1_700_000_002;
pub const STATUS_URI: &str = "https://status.example.test/list";
pub const IDENTIFIER_URI: &str = "https://status.example.test/identifier";

pub struct Lane {
    pub algorithm: Algorithm,
    pub suite: SignatureSuite,
    pub certificate: &'static [u8],
    pub active: &'static [u8],
    pub revoked: &'static [u8],
    pub identifier_active: &'static [u8],
    pub identifier_revoked: &'static [u8],
    pub extensions: &'static [u8],
    pub invalid_metadata: &'static [u8],
    pub negatives: [&'static [u8]; 6],
}

pub fn lanes() -> [Lane; 3] {
    [
        Lane {
            algorithm: Algorithm::P256,
            suite: SignatureSuite::iso(CoseSignatureAlgorithm::Es256, Iso18013SignatureCurve::P256)
                .unwrap(),
            certificate: include_bytes!("../fixtures/certificate-cwt/p256-leaf.der"),
            active: include_bytes!("../fixtures/certificate-cwt/256-index-active.cwt"),
            revoked: include_bytes!("../fixtures/certificate-cwt/256-index-revoked.cwt"),
            identifier_active: include_bytes!(
                "../fixtures/certificate-cwt/256-identifier-active.cwt"
            ),
            identifier_revoked: include_bytes!(
                "../fixtures/certificate-cwt/256-identifier-revoked.cwt"
            ),
            extensions: include_bytes!("../fixtures/certificate-cwt/256-identifier-rfu.cwt"),
            invalid_metadata: include_bytes!(
                "../fixtures/certificate-cwt/256-identifier-badmeta.cwt"
            ),
            negatives: [
                include_bytes!("../fixtures/certificate-cwt/256-index-wrong-hash.cwt"),
                include_bytes!("../fixtures/certificate-cwt/256-index-wrong-type.cwt"),
                include_bytes!("../fixtures/certificate-cwt/256-index-unprotected-type.cwt"),
                include_bytes!("../fixtures/certificate-cwt/256-index-unprotected-chain.cwt"),
                include_bytes!("../fixtures/certificate-cwt/256-index-duplicate-chain.cwt"),
                include_bytes!("../fixtures/certificate-cwt/256-index-wrong-algorithm.cwt"),
            ],
        },
        Lane {
            algorithm: Algorithm::P384,
            suite: SignatureSuite::iso(CoseSignatureAlgorithm::Es384, Iso18013SignatureCurve::P384)
                .unwrap(),
            certificate: include_bytes!("../fixtures/certificate-cwt/p384-leaf.der"),
            active: include_bytes!("../fixtures/certificate-cwt/384-index-active.cwt"),
            revoked: include_bytes!("../fixtures/certificate-cwt/384-index-revoked.cwt"),
            identifier_active: include_bytes!(
                "../fixtures/certificate-cwt/384-identifier-active.cwt"
            ),
            identifier_revoked: include_bytes!(
                "../fixtures/certificate-cwt/384-identifier-revoked.cwt"
            ),
            extensions: include_bytes!("../fixtures/certificate-cwt/384-identifier-rfu.cwt"),
            invalid_metadata: include_bytes!(
                "../fixtures/certificate-cwt/384-identifier-badmeta.cwt"
            ),
            negatives: [
                include_bytes!("../fixtures/certificate-cwt/384-index-wrong-hash.cwt"),
                include_bytes!("../fixtures/certificate-cwt/384-index-wrong-type.cwt"),
                include_bytes!("../fixtures/certificate-cwt/384-index-unprotected-type.cwt"),
                include_bytes!("../fixtures/certificate-cwt/384-index-unprotected-chain.cwt"),
                include_bytes!("../fixtures/certificate-cwt/384-index-duplicate-chain.cwt"),
                include_bytes!("../fixtures/certificate-cwt/384-index-wrong-algorithm.cwt"),
            ],
        },
        Lane {
            algorithm: Algorithm::P521,
            suite: SignatureSuite::iso(CoseSignatureAlgorithm::Es512, Iso18013SignatureCurve::P521)
                .unwrap(),
            certificate: include_bytes!("../fixtures/certificate-cwt/p521-leaf.der"),
            active: include_bytes!("../fixtures/certificate-cwt/521-index-active.cwt"),
            revoked: include_bytes!("../fixtures/certificate-cwt/521-index-revoked.cwt"),
            identifier_active: include_bytes!(
                "../fixtures/certificate-cwt/521-identifier-active.cwt"
            ),
            identifier_revoked: include_bytes!(
                "../fixtures/certificate-cwt/521-identifier-revoked.cwt"
            ),
            extensions: include_bytes!("../fixtures/certificate-cwt/521-identifier-rfu.cwt"),
            invalid_metadata: include_bytes!(
                "../fixtures/certificate-cwt/521-identifier-badmeta.cwt"
            ),
            negatives: [
                include_bytes!("../fixtures/certificate-cwt/521-index-wrong-hash.cwt"),
                include_bytes!("../fixtures/certificate-cwt/521-index-wrong-type.cwt"),
                include_bytes!("../fixtures/certificate-cwt/521-index-unprotected-type.cwt"),
                include_bytes!("../fixtures/certificate-cwt/521-index-unprotected-chain.cwt"),
                include_bytes!("../fixtures/certificate-cwt/521-index-duplicate-chain.cwt"),
                include_bytes!("../fixtures/certificate-cwt/521-index-wrong-algorithm.cwt"),
            ],
        },
    ]
}

pub struct TrustFixture {
    pub key: CryptoVerificationKey,
    pub certificate: Zeroizing<Vec<u8>>,
    pub selected: Zeroizing<Vec<u8>>,
    pub calls: Cell<usize>,
    pub reject: bool,
}

impl TrustFixture {
    pub fn new(lane: &Lane) -> Self {
        Self::with_scalar(lane, 2)
    }

    pub fn with_scalar(lane: &Lane, value: u8) -> Self {
        let length = lane
            .suite
            .curve()
            .signature_length()
            .unwrap()
            .checked_div(2)
            .unwrap();
        let mut scalar = Zeroizing::new(vec![0; length]);
        *scalar.last_mut().unwrap() = value;
        let (public, _private) =
            reallyme_crypto::dispatch::derive_keypair(lane.algorithm, &scalar).unwrap();
        Self {
            key: CryptoVerificationKey::new(lane.suite, Zeroizing::new(public), [7; 32]).unwrap(),
            certificate: Zeroizing::new(lane.certificate.to_vec()),
            selected: Zeroizing::new(lane.certificate.to_vec()),
            calls: Cell::new(0),
            reject: false,
        }
    }

    pub fn status(
        &self,
        lane: &Lane,
        token: &[u8],
    ) -> Result<VerifiedTokenStatusList, TokenStatusListError> {
        verify_token_status_list_cwt_with_x5chain_and_suite(
            token,
            lane.suite,
            self,
            STATUS_URI,
            NOW,
            TokenStatusListFreshnessPolicy::default(),
        )
    }

    pub fn identifiers(
        &self,
        lane: &Lane,
        token: &[u8],
    ) -> Result<VerifiedIdentifierList, TokenStatusListError> {
        verify_identifier_list_cwt_with_x5chain_and_suite(
            token,
            lane.suite,
            self,
            IDENTIFIER_URI,
            NOW,
            TokenStatusListFreshnessPolicy::default(),
        )
    }
}

impl CertificateValidator for TrustFixture {
    fn resolve(
        &self,
        headers: &CertificateHeaders<'_>,
        algorithm: i64,
    ) -> Result<CertificateSelection<'_>, ContainerError> {
        self.calls.set(self.calls.get().checked_add(1).unwrap());
        if self.reject
            || algorithm != self.key.suite().registration().identifier()
            || !headers
                .certificates()
                .eq(core::iter::once(self.certificate.as_slice()))
        {
            return Err(CoseError::InvalidKeyMaterial);
        }
        Ok(CertificateSelection {
            key: &self.key,
            end_entity_der: &self.selected,
        })
    }
}
