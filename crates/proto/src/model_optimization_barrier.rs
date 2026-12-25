// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Model the compiler barrier without replacing Zeroize's memory writes.

include!("generated/model_optimization_barrier_symbols_api.rs");

include!("generated/model_optimization_barrier_boundary_api.rs");

fn observe_impl<T: ?Sized>(_value: &T) {}
