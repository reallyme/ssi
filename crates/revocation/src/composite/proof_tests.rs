// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;
use core::mem::ManuallyDrop;
use core::ptr;

use time::OffsetDateTime;

use super::{
    CompositeRevocationPolicy, CompositeStatusChecker, OcspStatusChecker, SoftFailMode,
    StatusCheckError, StatusChecker, X509Certificate,
};
use crate::OcspPolicy;

type SourceResult = Result<(), StatusCheckError>;

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(3)]
fn composite_enforces_revocation_fallback_policy() {
    let now_unix: u64 = kani::any();
    let policy = CompositeRevocationPolicy {
        prefer_ocsp: kani::any(),
        prefer_crl: kani::any(),
        prefer_statuslist: kani::any(),
        soft_fail: if kani::any() {
            SoftFailMode::Strict
        } else if kani::any() {
            SoftFailMode::FallbackOnUnavailable
        } else {
            SoftFailMode::Fallback
        },
        now_unix: kani::any(),
        ocsp: OcspPolicy {
            require_next_update: kani::any(),
            max_age_secs: kani::any(),
            allowed_skew_secs: kani::any(),
        },
    };
    // This context owns no certificate bytes. Omit drop so the proof focuses
    // on policy and forwarding without entering the zeroization implementation.
    let certificate = ManuallyDrop::new(certificate_context());
    let ocsp_result: Option<SourceResult> = kani::any();
    let crl_result: Option<SourceResult> = kani::any();
    let ocsp = ocsp_result.map(|result| Source::new(result, &certificate, now_unix, policy.ocsp));
    let crl = crl_result.map(|result| Source::new(result, &certificate, now_unix, policy.ocsp));
    let enabled_ocsp = ocsp_result.filter(|_| policy.prefer_ocsp);
    let enabled_crl = crl_result.filter(|_| policy.prefer_crl);
    let valid_time = now_unix != 0 && now_unix == policy.now_unix;
    let mode = policy.soft_fail;
    let checker = CompositeStatusChecker {
        policy,
        ocsp: ocsp
            .as_ref()
            .map(|source| -> &dyn OcspStatusChecker { source }),
        crl: crl.as_ref().map(|source| -> &dyn StatusChecker { source }),
    };
    let result = checker.check(&certificate, now_unix);

    let ocsp_terminal = terminal_failure(enabled_ocsp, mode);
    let crl_terminal = terminal_failure(enabled_crl, mode);
    let expected = if !valid_time {
        Err(StatusCheckError::InvalidList)
    } else if let Some(error) = ocsp_terminal.or(crl_terminal) {
        Err(error)
    } else if enabled_ocsp == Some(Ok(())) || enabled_crl == Some(Ok(())) {
        Ok(())
    } else {
        enabled_crl
            .or(enabled_ocsp)
            .unwrap_or(Err(StatusCheckError::Unsupported))
    };

    assert_eq!(result, expected);
    assert_eq!(
        ocsp.as_ref().is_some_and(|source| source.called.get()),
        valid_time && enabled_ocsp.is_some()
    );
    assert_eq!(
        crl.as_ref().is_some_and(|source| source.called.get()),
        valid_time && enabled_crl.is_some() && ocsp_terminal.is_none()
    );
    kani::cover!(valid_time && enabled_ocsp.is_none() && enabled_crl.is_none());
    kani::cover!(
        enabled_ocsp == Some(Ok(()))
            && enabled_crl == Some(Err(StatusCheckError::Revoked))
            && result == Err(StatusCheckError::Revoked)
    );
    kani::cover!(
        mode == SoftFailMode::FallbackOnUnavailable
            && enabled_ocsp == Some(Err(StatusCheckError::Unavailable))
            && enabled_crl == Some(Ok(()))
            && result.is_ok()
    );
    kani::cover!(
        mode == SoftFailMode::Fallback
            && enabled_ocsp == Some(Err(StatusCheckError::Unknown))
            && enabled_crl == Some(Err(StatusCheckError::Unavailable))
            && result == Err(StatusCheckError::Unavailable)
    );
}

fn terminal_failure(source: Option<SourceResult>, mode: SoftFailMode) -> Option<StatusCheckError> {
    source.and_then(Result::err).filter(|error| {
        matches!(
            error,
            StatusCheckError::Revoked | StatusCheckError::Suspended
        ) || mode == SoftFailMode::Strict
            || (mode == SoftFailMode::FallbackOnUnavailable
                && *error != StatusCheckError::Unavailable)
    })
}

struct Source<'a> {
    result: SourceResult,
    certificate: &'a X509Certificate,
    now_unix: u64,
    policy: OcspPolicy,
    called: Cell<bool>,
}

impl<'a> Source<'a> {
    fn new(
        result: SourceResult,
        certificate: &'a X509Certificate,
        now_unix: u64,
        policy: OcspPolicy,
    ) -> Self {
        Self {
            result,
            certificate,
            now_unix,
            policy,
            called: Cell::new(false),
        }
    }
}

impl StatusChecker for Source<'_> {
    fn check(&self, certificate: &X509Certificate, now_unix: u64) -> SourceResult {
        assert!(ptr::eq(certificate, self.certificate));
        assert_eq!(now_unix, self.now_unix);
        assert!(!self.called.replace(true));
        self.result
    }
}

impl OcspStatusChecker for Source<'_> {
    fn check_with_policy(
        &self,
        certificate: &X509Certificate,
        now_unix: u64,
        policy: OcspPolicy,
    ) -> SourceResult {
        assert_eq!(policy, self.policy);
        self.check(certificate, now_unix)
    }
}

fn certificate_context() -> X509Certificate {
    // The composite checker only forwards the certificate to its sources.
    // An inert value lets the harness verify forwarding without invoking a parser.
    X509Certificate {
        der: Vec::new(),
        subject: String::new(),
        issuer: String::new(),
        subject_der: Vec::new(),
        issuer_der: Vec::new(),
        serial: Vec::new(),
        not_before: OffsetDateTime::UNIX_EPOCH,
        not_after: OffsetDateTime::UNIX_EPOCH,
        spki_der: Vec::new(),
        signature_algorithm_oid: String::new(),
        basic_constraints: None,
        key_usage: None,
        extended_key_usage: None,
        subject_key_identifier: None,
        authority_key_identifier: None,
        san_dns: Vec::new(),
        san_ip: Vec::new(),
        certificate_policies: Vec::new(),
        qc_statements: Default::default(),
        profile: Default::default(),
    }
}
