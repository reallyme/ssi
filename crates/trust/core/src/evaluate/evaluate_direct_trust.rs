// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use envelopes_x509::{
    policy::screen_chain_policy_only_no_path_validation, X509Certificate, X509Chain,
};
use identity_revocation_core::StatusChecker;

use super::{decision, evaluate_status};
use crate::{
    DirectTrustEntry, TrustAnchorEvidence, TrustAnchorKind, TrustConfig, TrustDecision, TrustError,
    TrustEvaluationContext, TrustFailureReason, TrustOutcome,
};

pub(super) fn evaluate_direct_trust(
    leaf: &X509Certificate,
    cfg: &TrustConfig,
    status_checker: Option<&dyn StatusChecker>,
) -> Result<Option<TrustDecision>, TrustError> {
    for (index, entry) in cfg.direct_trust.iter().enumerate() {
        if !direct_entry_matches_leaf(entry, leaf, &cfg.evaluation) {
            continue;
        }

        let chain = X509Chain {
            certs: vec![leaf.clone()],
        };
        if screen_chain_policy_only_no_path_validation(&chain, cfg.now, &cfg.policy).is_err() {
            return Ok(Some(decision(
                TrustOutcome::Rejected,
                None,
                cfg,
                None,
                Vec::new(),
                vec![TrustFailureReason::Policy],
            )));
        }

        let status = evaluate_status(&chain, cfg, status_checker)?;
        let anchor_index = u16::try_from(index).map_err(|_| TrustError::Internal)?;
        return Ok(Some(decision(
            status.outcome,
            (status.outcome == TrustOutcome::Trusted).then_some(chain),
            cfg,
            Some(TrustAnchorEvidence {
                kind: TrustAnchorKind::DirectEndEntity,
                configured_index: anchor_index,
            }),
            status.evidence,
            status.failures,
        )));
    }

    Ok(None)
}

pub(super) fn direct_entry_matches_leaf(
    entry: &DirectTrustEntry,
    leaf: &X509Certificate,
    context: &TrustEvaluationContext,
) -> bool {
    entry.certificate.der == leaf.der
        && entry.purpose == context.purpose
        && entry.policy_id == context.policy_id
        && context.source == Some(entry.source)
}
