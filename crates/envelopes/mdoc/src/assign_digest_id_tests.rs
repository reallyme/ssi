// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::assign_digest_id;
use crate::MdocEnvelopeError;
use reallyme_crypto::core::{CryptoError, RngOutputKind};
use reallyme_crypto::csprng::SecureRandom;
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;
use std::collections::BTreeSet;

struct Fixed {
    fail: bool,
}

impl SecureRandom for Fixed {
    fn fill_secure(&mut self, output: &mut [u8], _kind: RngOutputKind) -> Result<(), CryptoError> {
        if self.fail {
            return Err(CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE);
        }
        output.fill(0x42);
        Ok(())
    }
}

#[test]
fn uses_random_ids_and_bounds_collisions() {
    let mut used = BTreeSet::new();
    assert_eq!(
        assign_digest_id(&mut used, &mut Fixed { fail: false }),
        Ok(0x4242_4242)
    );
    assert_eq!(
        (assign_digest_id(&mut used, &mut Fixed { fail: false }))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(
            MdocEnvelopeError::RandomnessUnavailable
        ))
    );
    assert_eq!(
        (assign_digest_id(&mut used, &mut Fixed { fail: true }))
            .err()
            .map(IdentityReason::from),
        Some(IdentityReason::from(
            MdocEnvelopeError::RandomnessUnavailable
        ))
    );
}

#[test]
fn retries_a_collision_after_masking_and_can_assign_both_iso_endpoints() {
    struct Scripted(std::array::IntoIter<u64, 3>);

    impl SecureRandom for Scripted {
        fn fill_secure(
            &mut self,
            output: &mut [u8],
            _kind: RngOutputKind,
        ) -> Result<(), CryptoError> {
            let draw = self
                .0
                .next()
                .ok_or(CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE)?;
            if let Ok(slot) = <&mut [u8; super::DIGEST_ID_BYTES]>::try_from(output) {
                *slot = draw.to_be_bytes();
                Ok(())
            } else {
                Err(CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE)
            }
        }
    }

    let mut used = BTreeSet::new();
    let mut random = Scripted([0, 0x8000_0000, u64::MAX].into_iter());
    assert_eq!(assign_digest_id(&mut used, &mut random), Ok(0));
    assert_eq!(assign_digest_id(&mut used, &mut random), Ok(0x7fff_ffff));
    assert_eq!(used, BTreeSet::from([0, 0x7fff_ffff]));
}
