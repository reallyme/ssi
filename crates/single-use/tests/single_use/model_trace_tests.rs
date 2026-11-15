// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use std::sync::Arc;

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
