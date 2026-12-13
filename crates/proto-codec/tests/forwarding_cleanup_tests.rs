// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Allocation lifetime checks for the guarded forwarding owner.

#![cfg(not(target_arch = "wasm32"))]
#![allow(clippy::expect_used)]

use std::alloc::System;

use buffa::encoding::{Tag, WireType};
use reallyme_ssi_proto_codec::forwarding::{retain_status_list, ProtobufForwardingError};
use stats_alloc::{Region, StatsAlloc, INSTRUMENTED_SYSTEM};

#[global_allocator]
static ALLOCATOR: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

#[test]
fn private_forwarding_buffer_is_released_on_drop_and_decode_error() {
    // This integration-test binary has one test. Use a large enough wire
    // buffer that the test harness's own allocations cannot mask its lifetime.
    const UNKNOWN_PAYLOAD_BYTES: usize = 128 * 1024;
    let mut wire = Vec::new();
    Tag::new(100, WireType::LengthDelimited).encode(&mut wire);
    buffa::types::encode_bytes(&vec![0xa5; UNKNOWN_PAYLOAD_BYTES], &mut wire);

    let region = Region::new(ALLOCATOR);
    let forwarded = retain_status_list(&wire, wire.len()).expect("well-formed unknown field");
    assert_eq!(forwarded.as_bytes(), wire);
    assert!(region.change().bytes_allocated >= wire.len());
    assert!(region.change().bytes_deallocated < wire.len());
    drop(forwarded);
    assert!(region.change().bytes_deallocated >= wire.len());

    assert!(wire.pop().is_some());
    let region = Region::new(ALLOCATOR);
    assert_eq!(
        retain_status_list(&wire, wire.len()).err(),
        Some(ProtobufForwardingError::InvalidWire)
    );
    assert!(region.change().bytes_allocated >= wire.len());
    assert!(region.change().bytes_deallocated >= wire.len());
}
