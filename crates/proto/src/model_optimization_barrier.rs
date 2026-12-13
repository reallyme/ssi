// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Model the compiler barrier without replacing Zeroize's memory writes.

/// Original barrier selected by proof harnesses.
pub use zeroize::optimization_barrier as original;

/// Preserve the referenced memory in Kani's pre-code-generation model.
///
/// Zeroize's supported-target barrier is an empty assembly statement with
/// `readonly`, `preserves_flags`, and `nostack` options. It prevents dead-store
/// elimination but has no machine-level memory effect. Kani reasons over MIR
/// and cannot execute that assembly; only this observation is substituted.
/// The real erasure operations and their postconditions remain in the proof.
pub fn observe<T: ?Sized>(_value: &T) {}
