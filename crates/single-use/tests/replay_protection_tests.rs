// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Replay protection contract behavior through the typed and binary entry points.
#![allow(clippy::expect_used)]

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

use buffa::{DecodeOptions, EnumValue, Message};
use reallyme_single_use::replay::{
    execute_replay_protection, execute_replay_protection_protobuf, ReplayProtectionError,
    MAX_REPLAY_PROTECTION_REQUEST_BYTES,
};
use reallyme_single_use::{
    InMemorySingleUseStore, SingleUseClock, SingleUseError, SingleUseNamespace, SingleUseResult,
    SingleUseStore, SingleUseTime,
};
use reallyme_ssi_proto::generated::proto::identity::replay::v1::{
    replay_protection_request::Operation, replay_protection_result::Outcome, CheckReplayRequest,
    PurgeReplayRequest, RecordReplayRequest, ReplayCheckOutcome, ReplayNamespace,
    ReplayProtectionRequest, ReplayProtectionResult, ReplayPurgeOutcome, ReplayRecordOutcome,
};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;
use zeroize::Zeroizing;

const NOW: u64 = 1_700_000_000;
const EXPIRY: u64 = NOW + 60;
const LATER_EXPIRY: u64 = EXPIRY + 1;

struct Clock {
    now: AtomicU64,
    reads: AtomicUsize,
}

impl SingleUseClock for Clock {
    fn now(&self) -> SingleUseResult<SingleUseTime> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        let seconds = self.now.load(Ordering::Relaxed);
        Ok(SingleUseTime {
            unix_seconds: seconds,
            monotonic_seconds: seconds,
        })
    }
}

fn store() -> (InMemorySingleUseStore, Arc<Clock>) {
    let clock = Arc::new(Clock {
        now: AtomicU64::new(NOW),
        reads: AtomicUsize::new(0),
    });
    (
        InMemorySingleUseStore::with_clock_and_limits(clock.clone(), 40, 120)
            .expect("configured store"),
        clock,
    )
}

fn check(namespace: impl Into<EnumValue<ReplayNamespace>>, value: &str) -> ReplayProtectionRequest {
    ReplayProtectionRequest::default().with_operation(Operation::from(
        CheckReplayRequest::default()
            .with_namespace(namespace)
            .with_value(value),
    ))
}

fn record(namespace: ReplayNamespace, value: &str, expiry: u64) -> ReplayProtectionRequest {
    ReplayProtectionRequest::default().with_operation(Operation::from(
        RecordReplayRequest::default()
            .with_namespace(namespace)
            .with_value(value)
            .with_expires_at_unix(expiry),
    ))
}

fn wire_outcome(store: &dyn SingleUseStore, request: &ReplayProtectionRequest) -> Outcome {
    let bytes = Zeroizing::new(request.try_encode_to_vec().expect("generated request"));
    let result = execute_replay_protection_protobuf(store, &bytes).expect("execute request");
    let mut decoded: ReplayProtectionResult = DecodeOptions::new()
        .reject_unknown_fields()
        .decode_from_slice(&result)
        .expect("generated result");
    decoded.outcome.take().expect("result outcome")
}

#[test]
fn check_preserves_namespaces_and_collapses_unknown_consumed_and_expired() {
    let (store, clock) = store();
    let consumed = Outcome::Check(ReplayCheckOutcome::Consumed.into());
    let rejected = Outcome::Check(ReplayCheckOutcome::Rejected.into());
    for (domain, wire) in [
        (SingleUseNamespace::Dpop, ReplayNamespace::Dpop),
        (
            SingleUseNamespace::WalletAttestation,
            ReplayNamespace::WalletAttestation,
        ),
        (
            SingleUseNamespace::OpenId4VciCredentialNonce,
            ReplayNamespace::OpenId4VciCredentialNonce,
        ),
        (
            SingleUseNamespace::OpenId4VpRequestNonce,
            ReplayNamespace::OpenId4VpRequestNonce,
        ),
        (
            SingleUseNamespace::Application,
            ReplayNamespace::Application,
        ),
    ] {
        let request = check(wire, "issued");
        assert_eq!(wire_outcome(&store, &request), rejected);
        store.put(domain, "issued", EXPIRY).expect("issue value");
        assert_eq!(wire_outcome(&store, &request), consumed);
        assert_eq!(wire_outcome(&store, &request), rejected);
    }
    store
        .put(SingleUseNamespace::Dpop, "expires", EXPIRY)
        .expect("issue value");
    store
        .put(SingleUseNamespace::Dpop, "still-valid", LATER_EXPIRY)
        .expect("issue value");
    clock.now.store(EXPIRY, Ordering::Relaxed);
    assert_eq!(
        wire_outcome(&store, &check(ReplayNamespace::Dpop, "expires")),
        rejected
    );
    assert_eq!(
        wire_outcome(&store, &check(ReplayNamespace::Dpop, "still-valid")),
        consumed
    );
}

#[test]
fn record_deduplicates_atomically_without_issuing_a_consumable() {
    let (store, _) = store();
    let request = record(ReplayNamespace::Dpop, "proof-id", EXPIRY);
    let barrier = Barrier::new(4);
    let recorded = Outcome::Record(ReplayRecordOutcome::Recorded.into());
    let rejected = Outcome::Record(ReplayRecordOutcome::Rejected.into());
    let outcomes = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    wire_outcome(&store, &request)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("recording worker"))
            .collect::<Vec<_>>()
    });
    assert_eq!(
        outcomes.iter().filter(|value| **value == recorded).count(),
        1
    );
    assert_eq!(
        outcomes.iter().filter(|value| **value == rejected).count(),
        3
    );
    assert_eq!(
        wire_outcome(&store, &check(ReplayNamespace::Dpop, "proof-id")),
        Outcome::Check(ReplayCheckOutcome::Rejected.into())
    );
    assert_eq!(
        wire_outcome(
            &store,
            &record(ReplayNamespace::WalletAttestation, "proof-id", EXPIRY)
        ),
        recorded
    );
}

#[test]
fn purge_round_trips_and_uses_the_configured_store_clock() {
    let (store, clock) = store();
    store
        .put(SingleUseNamespace::Application, "expired", EXPIRY)
        .expect("issue expiring value");
    store
        .put(SingleUseNamespace::Application, "active", LATER_EXPIRY)
        .expect("issue active value");
    let before = clock.reads.load(Ordering::Relaxed);
    clock.now.store(EXPIRY, Ordering::Relaxed);
    let request = ReplayProtectionRequest::default()
        .with_operation(Operation::from(PurgeReplayRequest::default()));
    assert_eq!(
        wire_outcome(&store, &request),
        Outcome::Purge(ReplayPurgeOutcome::Pruned.into())
    );
    assert_eq!(
        Some(clock.reads.load(Ordering::Relaxed)),
        before.checked_add(1)
    );
    assert_eq!(
        wire_outcome(&store, &check(ReplayNamespace::Application, "expired")),
        Outcome::Check(ReplayCheckOutcome::Rejected.into())
    );
    assert_eq!(
        wire_outcome(&store, &check(ReplayNamespace::Application, "active")),
        Outcome::Check(ReplayCheckOutcome::Consumed.into())
    );
}

#[test]
fn invalid_requests_never_dispatch_to_the_store() {
    let (store, clock) = store();
    for (request, reason) in [
        (
            ReplayProtectionRequest::default(),
            ReplayProtectionError::MissingOperation,
        ),
        (
            check(ReplayNamespace::Unspecified, "value"),
            ReplayProtectionError::InvalidNamespace,
        ),
        (
            check(EnumValue::Unknown(999), "value"),
            ReplayProtectionError::InvalidNamespace,
        ),
        (
            check(ReplayNamespace::Dpop, ""),
            SingleUseError::InvalidKey.into(),
        ),
        (
            check(ReplayNamespace::Dpop, &"v".repeat(1_025)),
            SingleUseError::InvalidKey.into(),
        ),
        (
            record(ReplayNamespace::Dpop, "value", 0),
            SingleUseError::InvalidExpiry.into(),
        ),
    ] {
        assert_eq!(execute_replay_protection(&store, &request), Err(reason));
    }
    for (bytes, reason) in [
        (&[0xff][..], ReplayProtectionError::InvalidEncoding),
        (
            &[0x1a, 0x02, 0x08, 0x01],
            ReplayProtectionError::InvalidEncoding,
        ),
        (&[][..], ReplayProtectionError::MissingOperation),
    ] {
        assert_eq!(
            execute_replay_protection_protobuf(&store, bytes),
            Err(reason)
        );
    }
    let oversized = [0; MAX_REPLAY_PROTECTION_REQUEST_BYTES + 1];
    assert_eq!(
        execute_replay_protection_protobuf(&store, &oversized),
        Err(ReplayProtectionError::InputTooLarge)
    );
    assert_eq!(clock.reads.load(Ordering::Relaxed), 0);
}

#[test]
fn supplied_expiry_uses_the_store_clock_and_preserves_typed_errors() {
    let (store, _) = store();
    assert_eq!(
        execute_replay_protection(&store, &record(ReplayNamespace::Dpop, "old", NOW)),
        Err(ReplayProtectionError::Store(SingleUseError::InvalidExpiry))
    );
    for (error, reason) in [
        (
            ReplayProtectionError::InputTooLarge,
            IdentityCoreErrorReason::ResourceLimitExceeded,
        ),
        (
            ReplayProtectionError::InvalidEncoding,
            IdentityCoreErrorReason::InvalidEncoding,
        ),
        (
            ReplayProtectionError::MissingOperation,
            IdentityCoreErrorReason::InvalidInput,
        ),
        (
            ReplayProtectionError::InvalidNamespace,
            IdentityCoreErrorReason::InvalidInput,
        ),
        (
            ReplayProtectionError::Store(SingleUseError::InvalidExpiry),
            IdentityCoreErrorReason::SingleUseInvalidKey,
        ),
        (
            ReplayProtectionError::Store(SingleUseError::Unavailable),
            IdentityCoreErrorReason::SingleUseUnavailable,
        ),
        (
            ReplayProtectionError::EncodeFailed,
            IdentityCoreErrorReason::SerializationFailed,
        ),
    ] {
        assert_eq!(IdentityCoreErrorReason::from(error), reason);
    }
}
