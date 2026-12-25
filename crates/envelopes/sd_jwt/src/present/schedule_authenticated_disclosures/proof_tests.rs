// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{schedule_once, QueueEntry, SdJwtEnvelopeError};
use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason as IdentityReason;

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(5)]
fn an_authenticated_slot_is_emitted_at_most_once() {
    const WIDTH: usize = 3;
    let previously_scheduled: [bool; WIDTH] = kani::any();
    let observations: [Option<usize>; WIDTH] = kani::any();
    let mut scheduled = previously_scheduled;
    let mut emitted = [false; WIDTH];

    for observation in observations {
        let result = schedule_once(observation, None, &mut scheduled, |entry| {
            let flag = emitted.get_mut(entry.slot).expect("valid emitted slot");
            assert!(!*previously_scheduled
                .get(entry.slot)
                .expect("valid original slot"));
            assert!(!*flag);
            assert_eq!(entry.pass, 0);
            assert_eq!(Some(entry.slot), observation);
            *flag = true;
        });

        let invalid = observation.is_some_and(|slot| slot >= WIDTH);
        assert_eq!(
            result,
            if invalid {
                Err(SdJwtEnvelopeError::InvalidDisclosureFormat)
            } else {
                Ok(())
            }
        );
    }

    for (slot, ((was_scheduled, now_scheduled), did_emit)) in previously_scheduled
        .into_iter()
        .zip(scheduled)
        .zip(emitted)
        .enumerate()
    {
        let authenticated = observations.contains(&Some(slot));
        assert_eq!(did_emit, authenticated && !was_scheduled);
        assert_eq!(now_scheduled, authenticated || was_scheduled);
    }
    kani::cover!(observations == [Some(0), Some(0), None] && emitted == [true, false, false]);
    kani::cover!(
        observations == [Some(1), Some(1), None]
            && previously_scheduled.get(1) == Some(&true)
            && emitted.get(1) == Some(&false)
    );
    kani::cover!(observations == [None; WIDTH] && !emitted.contains(&true));
    kani::cover!(observations == [Some(WIDTH), None, None] && !emitted.contains(&true));
}

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
fn authenticated_child_priority_matches_the_next_retry_visit() {
    let parent: Option<(usize, usize)> = kani::any();
    let slot: usize = kani::any();
    let parent = parent.map(|(pass, slot)| QueueEntry { pass, slot });
    let result = QueueEntry::for_commitment(slot, parent);

    match parent {
        None => {
            assert_eq!(result, Ok(QueueEntry { pass: 0, slot }));
            kani::cover!(result.is_ok());
        }
        Some(parent) if slot > parent.slot => {
            assert_eq!(
                result,
                Ok(QueueEntry {
                    pass: parent.pass,
                    slot
                })
            );
            assert!(result.is_ok_and(|child| child > parent));
            kani::cover!(parent.pass == 0 && result.is_ok());
        }
        Some(parent) if parent.pass < usize::MAX => {
            assert_eq!(
                result,
                Ok(QueueEntry {
                    pass: parent.pass + 1,
                    slot
                })
            );
            assert!(result.is_ok_and(|child| child > parent));
            kani::cover!(parent.pass == 0 && slot < parent.slot && result.is_ok());
        }
        Some(_) => {
            assert_eq!(
                ((result).err().map(IdentityReason::from)),
                Some(IdentityReason::from(
                    SdJwtEnvelopeError::UnmatchedDisclosure
                ))
            );
            kani::cover!(result.is_err());
        }
    }
}
