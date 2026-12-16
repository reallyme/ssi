// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    disclosure, present, presentation, DisclosureMode, PredicateOperand, PresentationBinding,
    PresentationCommandReason, PresentationDisclosureFact, PresentationPresentRequest, VpApiError,
};

#[test]
fn present_rejects_selections_over_the_command_ceiling() {
    let too_many_claims = (0..=4_096)
        .map(|index| PresentationDisclosureFact {
            claim_path: format!("/claim_{index}"),
            mode: DisclosureMode::Reveal,
            operand: PredicateOperand::None,
        })
        .collect::<Vec<_>>();
    let oversized_claims = present(PresentationPresentRequest {
        presentation: presentation(),
        selected_credentials: vec!["credential-1".to_owned()],
        selected_claims: too_many_claims,
        holder_binding: PresentationBinding {
            nonce: [1u8; 32],
            audience_hash: [2u8; 32],
            expiry_unix: 1_800_000_000,
        },
        now_unix: 1_700_000_000,
    });
    assert!(matches!(
        oversized_claims,
        Err(VpApiError::InvalidCommand(
            PresentationCommandReason::InvalidDisclosure
        ))
    ));

    let oversized_credentials = present(PresentationPresentRequest {
        presentation: presentation(),
        selected_credentials: (0..=256)
            .map(|index| format!("credential-{index}"))
            .collect(),
        selected_claims: vec![disclosure()],
        holder_binding: PresentationBinding {
            nonce: [1u8; 32],
            audience_hash: [2u8; 32],
            expiry_unix: 1_800_000_000,
        },
        now_unix: 1_700_000_000,
    });
    assert!(matches!(
        oversized_credentials,
        Err(VpApiError::InvalidCommand(_))
    ));
}
