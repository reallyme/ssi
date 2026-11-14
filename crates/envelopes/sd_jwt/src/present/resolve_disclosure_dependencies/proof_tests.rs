// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{resolve_disclosure_dependencies, SdJwtEnvelopeError};

#[derive(Clone, Copy, PartialEq, Eq)]
struct Disclosure {
    digest: u8,
    child_digest: Option<u8>,
}

#[kani::proof]
#[kani::unwind(5)]
fn nested_disclosures_require_a_path_to_an_issuer_digest() {
    let root: u8 = kani::any();
    let first = symbolic_disclosure();
    let second = symbolic_disclosure();
    let reversed: bool = kani::any();
    let both_supplied: bool = kani::any();
    // Isolate reachability from duplicate detection in this harness. A
    // second harness checks that registration failures abort the traversal.
    kani::assume(first.digest != second.digest);
    kani::assume(first.child_digest.is_none() || first.child_digest == Some(second.digest));
    kani::assume(second.child_digest.is_none() || second.child_digest == Some(first.digest));
    let mut pending = if !both_supplied {
        [Some(first), None]
    } else if reversed {
        [Some(second), Some(first)]
    } else {
        [Some(first), Some(second)]
    };
    let mut reachable_from_first = None;
    let mut reachable_from_second = None;
    let mut first_accepted = false;
    let mut second_accepted = false;
    let result = resolve_disclosure_dependencies(&mut pending, |disclosure| {
        if disclosure.digest != root
            && reachable_from_first != Some(disclosure.digest)
            && reachable_from_second != Some(disclosure.digest)
        {
            return Ok(Some(disclosure));
        }
        if disclosure == first {
            assert!(!first_accepted);
            first_accepted = true;
            reachable_from_first = disclosure.child_digest;
        } else {
            assert!(both_supplied && disclosure == second && !second_accepted);
            second_accepted = true;
            reachable_from_second = disclosure.child_digest;
        }
        Ok(None)
    });

    // A shortest path in the two-disclosure graph is either a direct root
    // reference or a root reference followed by one disclosed edge.
    let first_reachable = first.digest == root
        || (both_supplied && second.digest == root && second.child_digest == Some(first.digest));
    let second_reachable = both_supplied
        && (second.digest == root
            || (first.digest == root && first.child_digest == Some(second.digest)));
    assert_eq!(first_accepted, first_reachable);
    assert_eq!(second_accepted, second_reachable);
    assert_eq!(
        result,
        if first_reachable && (!both_supplied || second_reachable) {
            Ok(())
        } else {
            Err(SdJwtEnvelopeError::UnmatchedDisclosure)
        }
    );

    kani::cover!(
        both_supplied
            && reversed
            && first.digest == root
            && first.child_digest.is_some()
            && result.is_ok(),
        "a child presented before its authenticated parent is retried"
    );
    kani::cover!(
        both_supplied
            && first.child_digest.is_some()
            && second.child_digest.is_some()
            && !first_accepted
            && !second_accepted
            && result.is_err(),
        "an unrooted cycle cannot authenticate either disclosure"
    );
    kani::cover!(!both_supplied && first.digest == root && result.is_ok());
}

#[kani::proof]
#[kani::unwind(5)]
fn a_duplicate_digest_error_stops_disclosure_processing() {
    let duplicate_at_first: bool = kani::any();
    let mut visited_first = false;
    let mut visited_second = false;
    let result = resolve_disclosure_dependencies(&mut [Some(true), Some(false)], |first| {
        if first {
            visited_first = true;
        } else {
            visited_second = true;
        }
        if first == duplicate_at_first {
            return Err(SdJwtEnvelopeError::DuplicateDigest);
        }
        Ok(Some(first))
    });
    assert_eq!(result, Err(SdJwtEnvelopeError::DuplicateDigest));
    assert!(visited_first);
    assert_eq!(visited_second, !duplicate_at_first);
    kani::cover!(duplicate_at_first && !visited_second && result.is_err());
    kani::cover!(!duplicate_at_first && visited_second && result.is_err());
}

fn symbolic_disclosure() -> Disclosure {
    Disclosure {
        digest: kani::any(),
        child_digest: kani::any(),
    }
}
