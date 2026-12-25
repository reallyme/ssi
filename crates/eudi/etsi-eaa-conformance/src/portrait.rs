// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ConformanceError, Result};

const MAX_DISCLOSURE_IDENTIFIER_BYTES: usize = 256;

include!("generated/portrait_api.rs");

include!("generated/portrait_methods_api.rs");

impl<'a> PortraitDisclosureRequest<'a> {
    fn new_impl(relying_party_id: &'a str, transaction_id: &'a str) -> Result<Self> {
        if valid_identifier(relying_party_id) && valid_identifier(transaction_id) {
            Ok(Self {
                relying_party_id,
                transaction_id,
            })
        } else {
            Err(ConformanceError::InvalidPortraitConfirmation)
        }
    }
}

include!("generated/portrait_models_api.rs");

#[derive(Clone, Copy, Eq, PartialEq)]
enum DisclosureState {
    WarningRequired,
    ConfirmationRequired,
    Authorized,
    Rejected,
    Disclosed,
}

impl<'a> PortraitDisclosureGate<'a> {
    const fn new_impl(request: PortraitDisclosureRequest<'a>) -> Self {
        Self {
            request,
            state: DisclosureState::WarningRequired,
        }
    }

    fn apply_impl(&mut self, event: PortraitDisclosureEvent<'_>) -> Result<bool> {
        match (self.state, event) {
            (DisclosureState::WarningRequired, PortraitDisclosureEvent::WarningDisplayed) => {
                self.state = DisclosureState::ConfirmationRequired;
                Ok(false)
            }
            (
                DisclosureState::ConfirmationRequired,
                PortraitDisclosureEvent::Decision {
                    relying_party_id,
                    transaction_id,
                    decision,
                },
            ) => {
                if relying_party_id != self.request.relying_party_id
                    || transaction_id != self.request.transaction_id
                {
                    return Err(ConformanceError::InvalidPortraitConfirmation);
                }
                self.state = match decision {
                    PortraitDisclosureDecision::Confirmed => DisclosureState::Authorized,
                    PortraitDisclosureDecision::Rejected => DisclosureState::Rejected,
                };
                Ok(false)
            }
            (DisclosureState::Authorized, PortraitDisclosureEvent::Disclose) => {
                self.state = DisclosureState::Disclosed;
                Ok(true)
            }
            (DisclosureState::WarningRequired, PortraitDisclosureEvent::Disclose) => {
                Err(ConformanceError::PortraitWarningRequired)
            }
            (DisclosureState::ConfirmationRequired, PortraitDisclosureEvent::Disclose) => {
                Err(ConformanceError::PortraitConfirmationRequired)
            }
            (DisclosureState::Rejected, PortraitDisclosureEvent::Disclose)
            | (DisclosureState::Disclosed, PortraitDisclosureEvent::Disclose) => {
                Err(ConformanceError::PortraitDisclosureDenied)
            }
            _ => Err(ConformanceError::InvalidPortraitConfirmation),
        }
    }
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_DISCLOSURE_IDENTIFIER_BYTES
        && value.trim() == value
        && !value.chars().any(char::is_control)
}
