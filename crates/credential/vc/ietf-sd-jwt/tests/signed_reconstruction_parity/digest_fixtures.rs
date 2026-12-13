// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_sd_jwt::{digest_disclosure, Disclosure, SdJwtEnvelopeError, SdJwtHashAlgorithm};

const MAX_FIXTURE_SALT_ATTEMPTS: u64 = 4096;

// Control the digest sort order of the signed fixture so that a child is
// examined before its parent even when the verifier indexes by digest.
pub(super) fn disclosure_with_digest_prefix(
    prefix: u8,
    create: impl Fn(&str) -> Result<Disclosure, SdJwtEnvelopeError>,
) -> (Disclosure, String) {
    (0..MAX_FIXTURE_SALT_ATTEMPTS)
        .find_map(|attempt| {
            let counter = (u128::from(prefix) << u64::BITS) | u128::from(attempt);
            let salt = codec_base64url::bytes_to_base64url(&counter.to_be_bytes());
            let disclosure = create(&salt).expect("encode fixture disclosure");
            let commitment = digest_disclosure(disclosure.encoded(), SdJwtHashAlgorithm::Sha256)
                .expect("hash fixture disclosure");
            commitment
                .starts_with(char::from(prefix))
                .then_some((disclosure, commitment))
        })
        .expect("find fixture digest with requested sort prefix")
}
