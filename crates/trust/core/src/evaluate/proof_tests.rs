// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;
use core::mem::ManuallyDrop;
use core::ptr;

use time::OffsetDateTime;

use super::evaluate_direct_trust::direct_entry_matches_leaf;
use super::{
    certificate_position, combine_outcome, evaluate_position_status, status_requirement,
    CertificatePosition, CertificateStatus, StatusCheckError, StatusChecker, StatusRequirement,
    TrustConfig, TrustFailureReason, TrustOutcome, X509Certificate, MAX_X509_CHAIN_CERTIFICATES,
};
use crate::{
    CertificateStatusPolicy, DirectTrustEntry, TrustEvaluationContext, TrustSourceEvidence,
};

#[kani::proof]
// Source and snapshot comparisons can each inspect all 32 identifier bytes.
#[kani::unwind(33)]
fn direct_trust_requires_exact_certificate_purpose_policy_and_snapshot() {
    let leaf_bytes: [u8; 2] = kani::any();
    let entry_bytes: [u8; 2] = kani::any();
    let leaf_has_tail: bool = kani::any();
    let entry_has_tail: bool = kani::any();
    let entry_source = TrustSourceEvidence {
        source_id: kani::any(),
        snapshot_id: kani::any(),
    };
    // Only the selectors consume these public bytes. Keep certificate
    // destruction outside the proof of identity and scope matching.
    let leaf = ManuallyDrop::new(certificate_context(leaf_bytes, leaf_has_tail));
    let entry = ManuallyDrop::new(DirectTrustEntry {
        certificate: certificate_context(entry_bytes, entry_has_tail),
        purpose: kani::any(),
        policy_id: kani::any(),
        source: entry_source,
    });
    let context = TrustEvaluationContext {
        purpose: kani::any(),
        policy_id: kani::any(),
        source: kani::any::<bool>().then(|| TrustSourceEvidence {
            source_id: kani::any(),
            snapshot_id: kani::any(),
        }),
        ..TrustEvaluationContext::default()
    };

    let [leaf_head, leaf_tail] = leaf_bytes;
    let [entry_head, entry_tail] = entry_bytes;
    let same_certificate = leaf_head == entry_head
        && leaf_has_tail == entry_has_tail
        && (!leaf_has_tail || leaf_tail == entry_tail);
    let same_context = entry.purpose == context.purpose && entry.policy_id == context.policy_id;
    let accepted = direct_entry_matches_leaf(&entry, &leaf, &context);

    assert_eq!(
        accepted,
        same_certificate
            && same_context
            && context.source.is_some_and(|source| {
                source.source_id == entry_source.source_id
                    && source.snapshot_id == entry_source.snapshot_id
            })
    );
    kani::cover!(accepted);
    kani::cover!(
        same_context
            && same_certificate
            && context.source.is_some_and(|source| {
                source.source_id == entry_source.source_id
                    && source.snapshot_id != entry_source.snapshot_id
            })
            && !accepted
    );
    kani::cover!(
        same_context
            && leaf_head == entry_head
            && leaf_has_tail != entry_has_tail
            && context.source == Some(entry_source)
            && !accepted
    );
}

type SourceResult = Result<(), StatusCheckError>;

#[kani::proof]
fn certificate_status_policy_maps_all_source_outcomes() {
    let cert = ManuallyDrop::new(certificate_context([0, 0], false));
    let requirement = kani::any();
    let present: bool = kani::any();
    let now: Option<u64> = kani::any();
    let checker = SymbolicChecker {
        certificate: &cert,
        now,
        result: kani::any(),
        called: Cell::new(false),
    };
    let report = evaluate_position_status(
        &cert,
        requirement,
        present.then_some(&checker as &dyn StatusChecker),
        now,
    );
    let (status, failure) = position_result(requirement, present, now.is_some(), checker.result);
    let expected = if matches!(
        status,
        CertificateStatus::Revoked | CertificateStatus::Suspended
    ) {
        TrustOutcome::Rejected
    } else if failure.is_some() {
        TrustOutcome::Indeterminate
    } else {
        TrustOutcome::Trusted
    };
    assert_eq!(report, (status, failure, expected));
    assert_eq!(
        checker.called.get(),
        requirement != StatusRequirement::Exempt && present && now.is_some()
    );

    kani::cover!(requirement == StatusRequirement::Required && status == CertificateStatus::Good);
    kani::cover!(
        requirement == StatusRequirement::Required
            && !present
            && expected == TrustOutcome::Indeterminate
    );
    kani::cover!(
        present && now.is_none() && failure == Some(TrustFailureReason::InvalidEvaluationTime)
    );
    kani::cover!(status == CertificateStatus::Revoked && expected == TrustOutcome::Rejected);
    kani::cover!(status == CertificateStatus::Suspended && expected == TrustOutcome::Rejected);
}

#[kani::proof]
fn status_requirements_follow_certificate_positions() {
    let length: usize = kani::any();
    kani::assume(length > 0 && length <= MAX_X509_CHAIN_CERTIFICATES);
    let index: usize = kani::any();
    kani::assume(index < length);
    let policy = CertificateStatusPolicy {
        leaf: kani::any(),
        intermediates: kani::any(),
        trust_anchor: kani::any(),
    };
    let config = TrustConfig {
        trust_roots: Vec::new(),
        now: OffsetDateTime::UNIX_EPOCH,
        policy: Default::default(),
        link_policy: Default::default(),
        evaluation: TrustEvaluationContext {
            status_policy: policy,
            ..TrustEvaluationContext::default()
        },
        direct_trust: Vec::new(),
    };
    let Ok(position) = certificate_position(index, length) else {
        assert!(false, "every position in a supported path is representable");
        return;
    };
    let requirement = status_requirement(position, &config);
    if index == 0 {
        assert_eq!(position, CertificatePosition::Leaf);
        assert_eq!(requirement, policy.leaf);
    } else if index.checked_add(1) == Some(length) {
        assert_eq!(position, CertificatePosition::TrustAnchor);
        assert_eq!(requirement, policy.trust_anchor);
    } else {
        let CertificatePosition::Intermediate(offset) = position else {
            assert!(false, "an internal certificate is an intermediate");
            return;
        };
        assert_eq!(usize::from(offset).checked_add(1), Some(index));
        assert_eq!(requirement, policy.intermediates);
    }
    kani::cover!(length == 1 && position == CertificatePosition::Leaf);
    kani::cover!(matches!(position, CertificatePosition::Intermediate(_)));
    kani::cover!(
        length == MAX_X509_CHAIN_CERTIFICATES && position == CertificatePosition::TrustAnchor
    );
}

#[kani::proof]
fn status_rejection_precedes_indeterminate_at_each_fold_step() {
    let prior: TrustOutcome = kani::any();
    let next: TrustOutcome = kani::any();
    let outcomes = [prior, next];
    let expected = if outcomes.contains(&TrustOutcome::Rejected) {
        TrustOutcome::Rejected
    } else if outcomes.contains(&TrustOutcome::Indeterminate) {
        TrustOutcome::Indeterminate
    } else {
        TrustOutcome::Trusted
    };
    let outcome = combine_outcome(prior, next);
    assert_eq!(outcome, expected);
    kani::cover!(
        prior == TrustOutcome::Rejected
            && next == TrustOutcome::Indeterminate
            && outcome == TrustOutcome::Rejected
    );
    kani::cover!(
        prior == TrustOutcome::Indeterminate
            && next == TrustOutcome::Rejected
            && outcome == TrustOutcome::Rejected
    );
    kani::cover!(outcome == TrustOutcome::Trusted);
}

fn position_result(
    requirement: StatusRequirement,
    present: bool,
    valid_time: bool,
    result: SourceResult,
) -> (CertificateStatus, Option<TrustFailureReason>) {
    use CertificateStatus as Status;
    use TrustFailureReason as Failure;

    match (requirement, present, valid_time, result) {
        (StatusRequirement::Exempt, _, _, _) => (Status::Exempt, None),
        (StatusRequirement::Optional, false, _, _) => (Status::NotChecked, None),
        (_, false, _, _) => (Status::Unavailable, Some(Failure::StatusUnavailable)),
        (_, true, false, _) => (Status::Unavailable, Some(Failure::InvalidEvaluationTime)),
        (_, true, true, Ok(())) => (Status::Good, None),
        (_, true, true, Err(error)) => match error {
            StatusCheckError::Revoked => (Status::Revoked, Some(Failure::StatusRevoked)),
            StatusCheckError::Suspended => (Status::Suspended, Some(Failure::StatusSuspended)),
            StatusCheckError::Unknown => (Status::Unknown, Some(Failure::StatusUnknown)),
            StatusCheckError::Unavailable => {
                (Status::Unavailable, Some(Failure::StatusUnavailable))
            }
            StatusCheckError::Expired => (Status::Stale, Some(Failure::StatusStale)),
            StatusCheckError::NotYetValid => {
                (Status::NotYetValid, Some(Failure::StatusNotYetValid))
            }
            StatusCheckError::InvalidSignature => (
                Status::InvalidSignature,
                Some(Failure::StatusInvalidSignature),
            ),
            StatusCheckError::Unsupported => {
                (Status::Unsupported, Some(Failure::StatusUnsupported))
            }
            _ => (Status::Malformed, Some(Failure::StatusMalformed)),
        },
    }
}

struct SymbolicChecker<'a> {
    certificate: &'a X509Certificate,
    now: Option<u64>,
    result: SourceResult,
    called: Cell<bool>,
}

impl StatusChecker for SymbolicChecker<'_> {
    fn check(&self, certificate: &X509Certificate, now_unix: u64) -> SourceResult {
        assert!(ptr::eq(certificate, self.certificate));
        assert_eq!(Some(now_unix), self.now);
        assert!(!self.called.replace(true));
        self.result
    }
}

fn certificate_context([head, tail]: [u8; 2], has_tail: bool) -> X509Certificate {
    X509Certificate {
        der: if has_tail {
            vec![head, tail]
        } else {
            vec![head]
        },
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
