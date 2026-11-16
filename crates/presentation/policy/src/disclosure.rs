// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use identity_credential_claims_core::DisclosureMode;

use identity_presentation_vp_core::model::{
    DisclosureMode as VpDisclosureMode, Presentation, SdJwtVcPresentation,
};

use crate::error::VpPolicyError;
use crate::evaluate::MAX_POLICY_DISCLOSURES;
use reallyme_ssi_proto::generated::legacy_json::{
    __buffa::oneof::legacy_json_value::Kind, LegacyJsonValue,
};
use zeroize::Zeroizing;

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

/// A policy-relevant disclosure intent extracted from a presentation.
#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct DisclosedClaim {
    /// Canonical claim path disclosed by the presentation.
    pub claim_path: String,

    /// Semantic disclosure mode satisfied for the claim.
    #[zeroize(skip)]
    pub mode: DisclosureMode,

    /// Authenticated public operand carried by the disclosure or proof.
    pub operand: crate::PredicateOperand,
}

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

/// Extract disclosed claims from any VP presentation (SD-JWT or ZK).
///
/// This is format-agnostic policy plumbing:
/// - SD-JWT disclosures imply `Reveal`
/// - ZK disclosures carry explicit disclosure modes
pub fn extract_disclosed_claims(pres: &Presentation) -> Result<Vec<DisclosedClaim>, VpPolicyError> {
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

    for encoded in &vp.disclosures {
        let bytes = Zeroizing::new(
            codec_base64url::base64url_to_bytes(encoded)
                .map_err(|_| VpPolicyError::ProofInvalid)?,
        );

        let value: LegacyJsonValue =
            serde_json::from_slice(&bytes).map_err(|_| VpPolicyError::ProofInvalid)?;

        // Policy only needs the selector. Signature, digest, and value checks stay in
        // the SD-JWT verification layer so policy does not depend on JOSE.
        let Some(Kind::ArrayValue(array)) = &value.kind else {
            return Err(VpPolicyError::ProofInvalid);
        };
        let Some(Kind::StringValue(claim_path)) =
            array.values.get(1).and_then(|value| value.kind.as_ref())
        else {
            return Err(VpPolicyError::ProofInvalid);
        };

        out.push(DisclosedClaim {
            claim_path: claim_path.as_ref().to_owned(),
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
        _ => Err(VpPolicyError::ProofInvalid),
    }
}

fn map_zk_disclosure_mode(mode: VpDisclosureMode) -> Result<DisclosureMode, VpPolicyError> {
    match mode {
        VpDisclosureMode::Unspecified => Err(VpPolicyError::ProofInvalid),
        VpDisclosureMode::Hidden => Ok(DisclosureMode::Hidden),
        VpDisclosureMode::Reveal => Ok(DisclosureMode::Reveal),
        VpDisclosureMode::Eq => Ok(DisclosureMode::Eq),
        VpDisclosureMode::Gte => Ok(DisclosureMode::Gte),
        VpDisclosureMode::Lte => Ok(DisclosureMode::Lte),
        VpDisclosureMode::Range => Ok(DisclosureMode::Range),
        VpDisclosureMode::MemberOfSet => Ok(DisclosureMode::MemberOfSet),
        _ => Err(VpPolicyError::ProofInvalid),
    }
}
