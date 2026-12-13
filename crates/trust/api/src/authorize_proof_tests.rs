// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::select_effective_state;

#[kani::proof]
#[kani::stub(
    reallyme_ssi_proto::model_optimization_barrier::original,
    reallyme_ssi_proto::model_optimization_barrier::observe
)]
#[kani::unwind(7)]
fn trusted_list_policy_selects_the_newest_state_at_the_evaluation_time() {
    let current: (i64, u32) = kani::any();
    let older: (i64, u32) = kani::any();
    let recent: (i64, u32) = kani::any();
    let now: (i64, u32) = kani::any();
    kani::assume(older < recent && recent < current);

    #[derive(Clone, Copy, Eq, PartialEq, Debug)]
    enum Row {
        Current,
        Withdrawn,
        OlderGrant,
    }
    let reverse: bool = kani::any();
    let states = if reverse {
        [Row::Current, Row::OlderGrant, Row::Withdrawn]
    } else {
        [Row::Current, Row::Withdrawn, Row::OlderGrant]
    };
    let selected = select_effective_state(states, now, |state| match state {
        Row::Current => current,
        Row::Withdrawn => recent,
        Row::OlderGrant => older,
    });
    let expected = if now >= current {
        Some(Row::Current)
    } else if now >= recent {
        Some(Row::Withdrawn)
    } else if now >= older {
        Some(Row::OlderGrant)
    } else {
        None
    };
    assert_eq!(selected, expected);
    kani::cover!(now == recent && selected == Some(Row::Withdrawn));
    kani::cover!(now == current && selected == Some(Row::Current));
    kani::cover!(now == older && selected == Some(Row::OlderGrant));
    kani::cover!(now < older && selected.is_none());
    kani::cover!(older.0 == recent.0 && recent.0 == current.0 && selected == Some(Row::Withdrawn));
}
