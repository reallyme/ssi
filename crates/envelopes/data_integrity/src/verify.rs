// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_did_types::DIDDocument;

use crate::proof::{DataIntegrityCryptosuite, DataIntegrityProofError};
use crate::suites::es256_jws_cid_2025::verify_es256_jws_cid_2025;

include!("generated/verify_result_api.rs");

include!("generated/verify_operations_api.rs");

fn verify_data_integrity_proof_impl(
    input: &DataIntegrityVerifyInput<'_>,
) -> Result<(), DataIntegrityProofError> {
    match input.cryptosuite {
        DataIntegrityCryptosuite::Es256JwsCid2025 => {
            verify_es256_jws_cid_2025(input.document).map_err(DataIntegrityProofError::from)
        }
        DataIntegrityCryptosuite::SlhDsaSha2_128sJwsCid2026
        | DataIntegrityCryptosuite::SlhDsaSha2_256sJwsCid2026 => verify_did_me_cid_proof(input),
    }
}

fn verify_did_me_cid_proof_impl(
    input: &DataIntegrityVerifyInput<'_>,
) -> Result<(), DataIntegrityProofError> {
    crate::cid_jws::verify(input.cryptosuite, input.document)
}
