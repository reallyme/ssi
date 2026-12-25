// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use identity_credential_claims_core::DisclosureMode;

use identity_presentation_vp_core::model::{
    DisclosureMode as VpDisclosureMode, Presentation, SdJwtVcPresentation,
};

use crate::error::VpPolicyError;
use crate::evaluate::MAX_POLICY_DISCLOSURES;
use identity_credential_claims_core::MAX_CLAIM_PATH_BYTES;
use reallyme_credential::committed::limits::MAX_COMMITMENT_CLAIMS;

pub(crate) fn validate_presentation_freshness(
    presentation: &Presentation,
    now_unix: u64,
    errors: &mut Vec<VpPolicyError>,
) {
    if let Presentation::Zk(presentation) = presentation {
        if now_unix >= presentation.freshness().expiry_unix {
            errors.push(VpPolicyError::Expired);
        }
    }
}

include!("generated/disclosure_models_api.rs");

impl core::fmt::Debug for DisclosedClaim {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DisclosedClaim")
            .field("claim_path", &"[REDACTED]")
            .field("mode", &self.mode)
            .field("operand", &"[REDACTED]")
            .finish()
    }
}

include!("generated/disclosure_operations_api.rs");

fn extract_disclosed_claims_impl(
    pres: &Presentation,
) -> Result<Vec<DisclosedClaim>, VpPolicyError> {
    match pres {
        Presentation::SdJwtVc(sd) => {
            extract_sd_jwt_disclosed_claims(sd).map_err(|_| VpPolicyError::ProofInvalid)
        }

        Presentation::Zk(zk) if zk.disclosures().len() > MAX_POLICY_DISCLOSURES => {
            Err(VpPolicyError::ProofInvalid)
        }

        Presentation::Zk(zk) => zk
            .disclosures()
            .iter()
            .map(|item| {
                Ok(DisclosedClaim {
                    claim_path: item.claim_path.clone(),
                    mode: map_zk_disclosure_mode(item.mode)?,
                    operand: operand_from_zk_disclosure(item)?,
                })
            })
            .collect(),

        // mdoc presentations are verified by the mdoc delivery layer and do not
        // carry VP disclosure semantics in this crate.
        Presentation::Mdoc(_) => Err(VpPolicyError::PresentationFormatNotAllowed),
        _ => Err(VpPolicyError::PresentationFormatNotAllowed),
    }
}

fn extract_sd_jwt_disclosed_claims(
    vp: &SdJwtVcPresentation,
) -> Result<Vec<DisclosedClaim>, VpPolicyError> {
    if vp.disclosures.len() > MAX_POLICY_DISCLOSURES {
        return Err(VpPolicyError::ProofInvalid);
    }
    let mut out = Vec::new();
    out.try_reserve(vp.disclosures.len())
        .map_err(|_| VpPolicyError::ProofInvalid)?;

    // Policy consumes only the selector. Use the same canonical decoder and
    // limits as the verifier so a second interpretation cannot select a claim.
    let depth = MAX_COMMITMENT_CLAIMS
        .checked_next_power_of_two()
        .and_then(|leaves| usize::try_from(leaves.trailing_zeros()).ok())
        .ok_or(VpPolicyError::ProofInvalid)?;
    for encoded in &vp.disclosures {
        let opening = identity_presentation_vp_core::opening::decode_opening(
            encoded,
            MAX_CLAIM_PATH_BYTES,
            depth,
        )
        .map_err(|_| VpPolicyError::ProofInvalid)?;
        out.push(DisclosedClaim {
            claim_path: opening.claim_path.as_ref().to_owned(),
            mode: DisclosureMode::Reveal,
            operand: crate::PredicateOperand::None,
        });
    }

    Ok(out)
}

fn operand_from_zk_disclosure(
    disclosure: &identity_presentation_vp_core::model::ClaimDisclosure,
) -> Result<crate::PredicateOperand, VpPolicyError> {
    use crate::PredicateOperand;
    match disclosure.mode {
        VpDisclosureMode::Reveal => {
            if disclosure.threshold.is_some()
                || disclosure.range.is_some()
                || disclosure.set.is_some()
            {
                return Err(VpPolicyError::ProofInvalid);
            }
            Ok(PredicateOperand::None)
        }
        VpDisclosureMode::Hidden => {
            if disclosure.revealed_value.is_some()
                || disclosure.threshold.is_some()
                || disclosure.range.is_some()
                || disclosure.set.is_some()
            {
                return Err(VpPolicyError::ProofInvalid);
            }
            Ok(PredicateOperand::None)
        }
        VpDisclosureMode::Eq => disclosure
            .revealed_value
            .clone()
            .map(PredicateOperand::Value)
            .ok_or(VpPolicyError::ProofInvalid),
        VpDisclosureMode::Gte | VpDisclosureMode::Lte => disclosure
            .threshold
            .map(PredicateOperand::Threshold)
            .ok_or(VpPolicyError::ProofInvalid),
        VpDisclosureMode::Range => disclosure
            .range
            .as_ref()
            .filter(|range| range.min <= range.max)
            .map(|range| PredicateOperand::Range {
                min: range.min,
                max: range.max,
            })
            .ok_or(VpPolicyError::ProofInvalid),
        VpDisclosureMode::MemberOfSet => disclosure
            .set
            .as_ref()
            .filter(|set| !set.values.is_empty())
            .map(|set| PredicateOperand::Set(set.values.clone()))
            .ok_or(VpPolicyError::ProofInvalid),
        VpDisclosureMode::Unspecified => Err(VpPolicyError::ProofInvalid),
    }
}

fn map_zk_disclosure_mode(mode: VpDisclosureMode) -> Result<DisclosureMode, VpPolicyError> {
    if mode == VpDisclosureMode::Unspecified {
        return Err(VpPolicyError::ProofInvalid);
    }
    Ok(mode)
}
