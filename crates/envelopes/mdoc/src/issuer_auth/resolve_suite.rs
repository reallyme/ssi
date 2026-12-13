// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{suite_policy, MdocIssuerAuthenticationSuite, MdocIssuerCertificatePathValidation};
use envelopes_x509::{
    certificate_subject_public_key_info, SubjectPublicKeyAlgorithm, SubjectPublicKeyInfo,
};
use reallyme_cose::containers::{
    CertificateHeaders, CertificateSelection, CertificateValidator, ContainerError,
    ContainerErrorReason as Reason, CryptoVerificationKey,
};
use reallyme_cose::CoseSignatureAlgorithm;
use std::cell::{OnceCell, RefCell};
use zeroize::Zeroizing;

// These private capability owners are never wire messages. The shared schema
// owns policy, trust metadata and result storage; COSE owns the effective key.
pub(super) struct ResolvedSuite {
    pub key: CryptoVerificationKey,
    pub certificates: Zeroizing<Vec<Vec<u8>>>,
    pub path: MdocIssuerCertificatePathValidation,
}

pub(super) struct ResolveSuite<F> {
    pub callback: RefCell<Option<F>>,
    pub signed: Zeroizing<u64>,
    pub resolved: OnceCell<ResolvedSuite>,
}

impl<F> CertificateValidator for ResolveSuite<F>
where
    F: FnOnce(
        MdocIssuerAuthenticationSuite,
        &[Vec<u8>],
        u64,
    ) -> Option<MdocIssuerCertificatePathValidation>,
{
    fn resolve(
        &self,
        headers: &CertificateHeaders<'_>,
        algorithm: i64,
    ) -> Result<CertificateSelection<'_>, ContainerError> {
        let suite = suite_policy::suite_from_registration(algorithm).ok_or(Reason::Algorithm)?;
        let mut certificates = Zeroizing::new(Vec::new());
        certificates
            .try_reserve_exact(headers.certificates().len())
            .map_err(|_| Reason::Limit)?;
        for certificate in headers.certificates() {
            let mut owned = Zeroizing::new(Vec::new());
            owned
                .try_reserve_exact(certificate.len())
                .map_err(|_| Reason::Limit)?;
            owned.extend_from_slice(certificate);
            certificates.push(std::mem::take(&mut *owned));
        }
        let callback = self
            .callback
            .try_borrow_mut()
            .map_err(|_| Reason::Key)?
            .take()
            .ok_or(Reason::Key)?;
        let mut path = callback(suite, &certificates, *self.signed).ok_or(Reason::Key)?;
        if path.suite.as_known() != Some(suite)
            || path.not_before_unix > path.not_after_unix
            || path.iaca_not_before_unix > path.iaca_not_after_unix
        {
            return Err(Reason::Key.into());
        }
        let leaf = certificates.first().ok_or(Reason::Key)?;
        let SubjectPublicKeyInfo {
            algorithm,
            public_key,
        } = certificate_subject_public_key_info(leaf).map_err(|_| Reason::Key)?;
        let public_key = public_key.into_zeroizing();
        if algorithm != leaf_algorithm(suite).ok_or(Reason::Key)?
            || !reallyme_crypto::operations::constant_time::equal(
                public_key.as_slice(),
                path.public_key_sec1.as_slice(),
            )
        {
            return Err(Reason::Key.into());
        }
        let context = reallyme_crypto::sha2::digest(leaf);
        let key = CryptoVerificationKey::new(
            suite_policy::cose_suite(suite).map_err(|_| Reason::Algorithm)?,
            std::mem::take(&mut path.public_key_sec1).into_zeroizing(),
            *context.as_bytes(),
        )?;
        self.resolved
            .set(ResolvedSuite {
                key,
                certificates,
                path,
            })
            .map_err(|_| Reason::Key)?;
        let resolved = self.resolved.get().ok_or(Reason::Key)?;
        Ok(CertificateSelection {
            key: &resolved.key,
            end_entity_der: resolved.certificates.first().ok_or(Reason::Key)?,
        })
    }
}

pub(super) fn leaf_algorithm(
    suite: MdocIssuerAuthenticationSuite,
) -> Option<SubjectPublicKeyAlgorithm> {
    match suite {
        MdocIssuerAuthenticationSuite::Es256P256 => Some(SubjectPublicKeyAlgorithm::P256),
        MdocIssuerAuthenticationSuite::Es384P384 => Some(SubjectPublicKeyAlgorithm::P384),
        MdocIssuerAuthenticationSuite::Es512P521 => Some(SubjectPublicKeyAlgorithm::P521),
        _ => None,
    }
}

pub(super) fn ml_dsa_leaf_algorithm(
    registration: CoseSignatureAlgorithm,
) -> Option<SubjectPublicKeyAlgorithm> {
    match registration {
        CoseSignatureAlgorithm::MlDsa44 => Some(SubjectPublicKeyAlgorithm::MlDsa44),
        CoseSignatureAlgorithm::MlDsa65 => Some(SubjectPublicKeyAlgorithm::MlDsa65),
        CoseSignatureAlgorithm::MlDsa87 => Some(SubjectPublicKeyAlgorithm::MlDsa87),
        _ => None,
    }
}
