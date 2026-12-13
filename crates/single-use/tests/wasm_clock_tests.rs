// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Browser and bare-Wasm clock injection tests.

#![cfg(all(target_arch = "wasm32", target_os = "unknown"))]
#![allow(clippy::expect_used)]

use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

use reallyme_single_use::{
    InMemorySingleUseStore, SingleUseClock, SingleUseError, SingleUseNamespace, SingleUseResult,
    SingleUseStore, SingleUseTime,
};
use wasm_bindgen_test::wasm_bindgen_test;

struct HostClock {
    unix: AtomicU64,
    monotonic: AtomicU64,
}

impl SingleUseClock for HostClock {
    fn now(&self) -> SingleUseResult<SingleUseTime> {
        Ok(SingleUseTime {
            unix_seconds: self.unix.load(Ordering::Relaxed),
            monotonic_seconds: self.monotonic.load(Ordering::Relaxed),
        })
    }
}

#[wasm_bindgen_test]
fn injected_clock_enforces_one_use_and_monotonic_expiry() {
    let clock = Arc::new(HostClock {
        unix: AtomicU64::new(100),
        monotonic: AtomicU64::new(10),
    });
    let store = InMemorySingleUseStore::with_clock_and_limits(clock.clone(), 10, 60)
        .expect("bounded store");
    let namespace = SingleUseNamespace::Application;
    store
        .put(namespace, "first", 105)
        .expect("issue first value");
    store.consume(namespace, "first").expect("consume once");
    assert_eq!(
        store.consume(namespace, "first"),
        Err(SingleUseError::Rejected)
    );

    store
        .put(namespace, "second", 105)
        .expect("issue another value");
    clock.unix.store(90, Ordering::Relaxed);
    clock.monotonic.store(15, Ordering::Relaxed);
    assert_eq!(
        store.consume(namespace, "second"),
        Err(SingleUseError::Rejected)
    );
}
