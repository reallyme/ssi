// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ConformanceError, Result};

mod eu_profile;
mod parse;

pub use eu_profile::{
    resolve_eu_profile_requirement, validate_eu_profile_requirement_registry,
    EuProfileRequirementControl, EuProfileRequirementSummary, EuProfileSource,
};

use parse::{
    normative_trace_lines, parse_applicability, parse_eu_profile_status, parse_handler,
    parse_trace_columns, source_metadata, validate_lookup_identifier,
};

include!("generated/requirements_models_api.rs");

impl RequirementDisposition {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "code_and_composed_evidence" => Ok(Self::CodeAndComposedEvidence),
            "external_evidence_required" => Ok(Self::ExternalEvidenceRequired),
            "not_applicable" => Ok(Self::NotApplicable),
            _ => Err(ConformanceError::InvalidNormativeRequirementRegistry),
        }
    }
}

include!("generated/requirements_methods_api.rs");

impl RequirementTraceEvidence {
    const fn from_columns(
        disposition: RequirementDisposition,
        columns: &parse::TraceColumns<'static>,
    ) -> Self {
        Self {
            source_edition: columns.source_edition,
            disposition,
            owner_repository: columns.owner_repository,
            code_path: columns.code_path,
            code_symbol: columns.code_symbol,
            test_path: columns.test_path,
            test_symbol: columns.test_symbol,
            external_evidence: columns.external_evidence,
            justification: columns.justification,
        }
    }

    const fn source_edition_impl(self) -> &'static str {
        self.source_edition
    }
    const fn disposition_impl(self) -> RequirementDisposition {
        self.disposition
    }
    const fn owner_repository_impl(self) -> &'static str {
        self.owner_repository
    }
    const fn code_path_impl(self) -> &'static str {
        self.code_path
    }
    const fn code_symbol_impl(self) -> &'static str {
        self.code_symbol
    }
    const fn test_path_impl(self) -> &'static str {
        self.test_path
    }
    const fn test_symbol_impl(self) -> &'static str {
        self.test_symbol
    }
    const fn external_evidence_impl(self) -> &'static str {
        self.external_evidence
    }
    const fn justification_impl(self) -> &'static str {
        self.justification
    }
}

const HANDLER_COUNT: usize = 16;
const EXPECTED_HANDLER_COUNTS: [u16; HANDLER_COUNT] =
    [145, 103, 100, 128, 72, 63, 21, 4, 59, 1, 6, 6, 2, 28, 1, 1];

impl NormativeRequirementControl {
    const fn identifier_impl(self) -> &'static str {
        self.identifier
    }

    const fn part_impl(self) -> NormativeRequirementPart {
        self.part
    }

    const fn handler_impl(self) -> NormativeRequirementHandler {
        self.handler
    }

    const fn evidence_boundary_impl(self) -> ComposedEvidenceBoundary {
        self.evidence_boundary
    }

    const fn applicability_impl(self) -> NormativeRequirementApplicability {
        self.applicability
    }

    const fn eu_profile_status_impl(self) -> NormativeEuProfileStatus {
        self.eu_profile_status
    }

    const fn evidence_impl(self) -> RequirementTraceEvidence {
        self.evidence
    }
}

include!("generated/requirements_operations_api.rs");

fn resolve_normative_requirement_impl(identifier: &str) -> Result<NormativeRequirementControl> {
    validate_lookup_identifier(identifier)?;

    let mut match_found = None;
    for line in normative_trace_lines() {
        let columns = parse_trace_columns(line)?;
        let Some((part, evidence_boundary)) = source_metadata(columns.source) else {
            continue;
        };
        if columns.identifier != identifier {
            continue;
        }
        if match_found.is_some() {
            return Err(ConformanceError::InvalidNormativeRequirementRegistry);
        }
        if columns.disposition != "code_and_composed_evidence" || columns.external_evidence == "-" {
            return Err(ConformanceError::InvalidNormativeRequirementRegistry);
        }
        let disposition = RequirementDisposition::parse(columns.disposition)?;
        match_found = Some(NormativeRequirementControl {
            identifier: columns.identifier,
            part,
            handler: parse_handler(columns.code_symbol)?,
            evidence_boundary,
            applicability: parse_applicability(columns.applicability)?,
            eu_profile_status: parse_eu_profile_status(columns.eu_profile_status)?,
            evidence: RequirementTraceEvidence::from_columns(disposition, &columns),
        });
    }

    match_found.ok_or(ConformanceError::UnknownNormativeRequirement)
}

fn validate_normative_requirement_registry_impl() -> Result<NormativeRequirementSummary> {
    let mut summary = NormativeRequirementSummary {
        part1: 0,
        part2: 0,
        part3: 0,
        total: 0,
    };
    let mut handler_counts = [0_u16; HANDLER_COUNT];

    for line in normative_trace_lines() {
        let columns = parse_trace_columns(line)?;
        let Some((part, _)) = source_metadata(columns.source) else {
            continue;
        };
        let control = resolve_normative_requirement(columns.identifier)?;
        if control.part != part {
            return Err(ConformanceError::InvalidNormativeRequirementRegistry);
        }
        let handler_index = handler_index(control.handler);
        let handler_count = handler_counts
            .get_mut(handler_index)
            .ok_or(ConformanceError::InvalidNormativeRequirementRegistry)?;
        *handler_count = handler_count
            .checked_add(1)
            .ok_or(ConformanceError::InvalidNormativeRequirementRegistry)?;
        match part {
            NormativeRequirementPart::Part1 => {
                summary.part1 = summary
                    .part1
                    .checked_add(1)
                    .ok_or(ConformanceError::InvalidNormativeRequirementRegistry)?;
            }
            NormativeRequirementPart::Part2 => {
                summary.part2 = summary
                    .part2
                    .checked_add(1)
                    .ok_or(ConformanceError::InvalidNormativeRequirementRegistry)?;
            }
            NormativeRequirementPart::Part3 => {
                summary.part3 = summary
                    .part3
                    .checked_add(1)
                    .ok_or(ConformanceError::InvalidNormativeRequirementRegistry)?;
            }
        }
        summary.total = summary
            .total
            .checked_add(1)
            .ok_or(ConformanceError::InvalidNormativeRequirementRegistry)?;
    }

    if summary.part1 == 548
        && summary.part2 == 88
        && summary.part3 == 104
        && summary.total == 740
        && handler_counts == EXPECTED_HANDLER_COUNTS
    {
        Ok(summary)
    } else {
        Err(ConformanceError::InvalidNormativeRequirementRegistry)
    }
}

const fn handler_index(handler: NormativeRequirementHandler) -> usize {
    match handler {
        NormativeRequirementHandler::CommonAttestation => 0,
        NormativeRequirementHandler::SdJwtCredential => 1,
        NormativeRequirementHandler::MdocCredential => 2,
        NormativeRequirementHandler::JsonLdCredential => 3,
        NormativeRequirementHandler::X509AttributeCertificate => 4,
        NormativeRequirementHandler::OpenId4VpPresentation => 5,
        NormativeRequirementHandler::MdocPresentation => 6,
        NormativeRequirementHandler::SdJwtPresentation => 7,
        NormativeRequirementHandler::IssuerMetadata => 8,
        NormativeRequirementHandler::CredentialOffer => 9,
        NormativeRequirementHandler::AuthorizationCode => 10,
        NormativeRequirementHandler::PreAuthorizedCode => 11,
        NormativeRequirementHandler::DpopAuthorization => 12,
        NormativeRequirementHandler::CredentialRequest => 13,
        NormativeRequirementHandler::CredentialResponseEncryption => 14,
        NormativeRequirementHandler::Notification => 15,
    }
}
