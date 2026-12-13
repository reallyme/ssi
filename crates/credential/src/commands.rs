// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! SDK-facing credential commands backed by protocol-neutral credential logic.

include!("commands/section_01.rs");
include!("commands/section_02.rs");
include!("commands/build_evidence_checks.rs");
include!("commands/validate_x509_issued_credential.rs");

#[cfg(kani)]
mod evidence_proof_tests;
#[cfg(kani)]
mod proof_tests;
