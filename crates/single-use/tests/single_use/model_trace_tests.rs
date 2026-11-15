// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use std::sync::{Arc, Barrier};
use std::thread;

use reallyme_single_use::{
    InMemorySingleUseStore as RawInMemorySingleUseStore, SingleUseClock, SingleUseError,
    SingleUseNamespace, SingleUseStore,
};

use super::{TestClock, NAMESPACE, NOW};

#[test]
fn modeled_consume_is_local_and_pruned_values_stay_absent_after_clock_rollback() {
    let clock = Arc::new(TestClock::at(NOW));
    let clock_source: Arc<dyn SingleUseClock> = clock.clone();
    let store = RawInMemorySingleUseStore::with_clock_and_limits(clock_source, 10, 2)
        .expect("the fixed test limits are valid");
    let second = SingleUseNamespace::OpenId4VpRequestNonce;
    let expires = NOW.checked_add(2).expect("model deadline");
    assert_eq!(store.put(NAMESPACE, "model", expires), Ok(()));
    assert_eq!(store.put(second, "model", expires), Ok(()));

    assert_eq!(store.consume(NAMESPACE, "model"), Ok(()));
    assert_eq!(
        store.consume(NAMESPACE, "model"),
        Err(SingleUseError::Rejected)
    );
    // Pruning at the wall-clock deadline removes the unconsumed issuance
    // in the other namespace. A later wall-clock rollback cannot restore it.
    clock.set_wall(expires);
    assert_eq!(store.prune(), Ok(()));
    clock.set_wall(NOW);
    assert_eq!(
        store.consume(second, "model"),
        Err(SingleUseError::Rejected)
    );
}

#[test]
fn modeled_consume_does_not_remove_another_namespaces_live_issuance() {
    let clock = Arc::new(TestClock::at(NOW));
    let store = RawInMemorySingleUseStore::with_clock_and_limits(clock, 10, 2)
        .expect("the fixed test limits are valid");
    let second = SingleUseNamespace::OpenId4VpRequestNonce;
    let expires = NOW.checked_add(2).expect("model deadline");
    for namespace in [NAMESPACE, second] {
        assert_eq!(store.put(namespace, "model", expires), Ok(()));
    }
    assert_eq!(store.consume(NAMESPACE, "model"), Ok(()));
    assert_eq!(store.consume(second, "model"), Ok(()));
}

#[test]
fn modeled_replay_retention_survives_clock_jumps_until_both_deadlines() {
    let clock = Arc::new(TestClock::at(NOW));
    let clock_source: Arc<dyn SingleUseClock> = clock.clone();
    let store = RawInMemorySingleUseStore::with_clock_and_limits(clock_source, 10, 2)
        .expect("the fixed test limits are valid");
    let namespace = SingleUseNamespace::Dpop;
    let sibling = SingleUseNamespace::WalletAttestation;
    let key = "model-replay";
    let first_expiry = NOW.checked_add(2).expect("model deadline");
    let forward_wall = NOW.checked_add(3).expect("wall-clock adjustment");
    let retry_expiry = first_expiry.checked_add(2).expect("retry deadline");
    let deferred_expiry = forward_wall.checked_add(2).expect("deferred deadline");
    let new_expiry = deferred_expiry
        .checked_add(2)
        .expect("second recording deadline");

    assert_eq!(store.record_once(namespace, key, first_expiry), Ok(()));
    clock.set_wall(forward_wall);
    assert_eq!(store.prune(), Ok(()));
    clock.set_wall(NOW);
    assert_eq!(store.record_once(sibling, key, first_expiry), Ok(()));
    assert_eq!(
        store.record_once(namespace, key, first_expiry),
        Err(SingleUseError::Rejected)
    );
    // The original deadline passes on both clocks after absolute deferral.
    // That deferred absolute deadline still keeps the recording live.
    clock.set(first_expiry);
    assert_eq!(
        store.record_once(namespace, key, retry_expiry),
        Err(SingleUseError::Rejected)
    );
    assert_eq!(store.record_once(sibling, key, retry_expiry), Ok(()));
    clock.set(deferred_expiry);
    assert_eq!(store.record_once(namespace, key, new_expiry), Ok(()));
}

#[test]
fn modeled_concurrent_recording_has_one_success_per_namespace() {
    let clock = Arc::new(TestClock::at(NOW));
    let store = Arc::new(
        RawInMemorySingleUseStore::with_clock_and_limits(clock, 10, 2)
            .expect("the fixed test limits are valid"),
    );
    let ready = Arc::new(Barrier::new(2));
    let expires = NOW.checked_add(2).expect("model deadline");
    let callers = std::array::from_fn::<_, 2, _>(|_| {
        let store = Arc::clone(&store);
        let ready = Arc::clone(&ready);
        thread::spawn(move || {
            ready.wait();
            store.record_once(SingleUseNamespace::Dpop, "model-replay", expires)
        })
    });
    let outcomes = callers.map(|caller| caller.join().expect("the recording call must return"));
    assert_eq!(outcomes.iter().filter(|result| result.is_ok()).count(), 1);
    assert!(outcomes.contains(&Err(SingleUseError::Rejected)));
    assert_eq!(
        store.record_once(
            SingleUseNamespace::WalletAttestation,
            "model-replay",
            expires
        ),
        Ok(())
    );
}
