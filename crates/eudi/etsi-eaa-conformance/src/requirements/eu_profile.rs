// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Current consolidated EU-profile requirement routing.

use crate::{ConformanceError, Result};

use super::{
    parse::{normative_trace_lines, parse_trace_columns, validate_lookup_identifier},
    RequirementDisposition, RequirementTraceEvidence,
};

const EU_PROFILE_LEDGER: &str = include_str!("../../requirements/eu-2026-profile.tsv");
const EU_LEDGER_COLUMN_COUNT: usize = 4;

include!("generated/eu_profile_models_api.rs");

impl EuProfileSource {
    const fn trace_name(self) -> &'static str {
        match self {
            Self::Cir2024_2977 => "CIR-2024-2977",
            Self::Cir2024_2979 => "CIR-2024-2979",
            Self::Cir2024_2982 => "CIR-2024-2982",
            Self::Etsi119472Part1Eu => "ETSI-119-472-1-EU",
            Self::Etsi119472Part2Eu => "ETSI-119-472-2-EU",
            Self::Etsi119472Part3Eu => "ETSI-119-472-3-EU",
        }
    }
}

include!("generated/eu_profile_methods_api.rs");

impl EuProfileRequirementControl {
    const fn source_impl(self) -> EuProfileSource {
        self.source
    }

    const fn identifier_impl(self) -> &'static str {
        self.identifier
    }

    const fn applicability_impl(self) -> &'static str {
        self.applicability
    }

    const fn eu_profile_status_impl(self) -> &'static str {
        self.eu_profile_status
    }

    const fn ledger_enforcement_impl(self) -> &'static str {
        self.ledger_enforcement
    }

    const fn evidence_impl(self) -> RequirementTraceEvidence {
        self.evidence
    }
}

include!("generated/eu_profile_operations_api.rs");

fn resolve_eu_profile_requirement_impl(
    source: EuProfileSource,
    identifier: &str,
) -> Result<EuProfileRequirementControl> {
    validate_lookup_identifier(identifier)?;
    let source_name = source.trace_name();
    let ledger_row = find_ledger_row(source, identifier)?;
    let expected_disposition = ledger_disposition(ledger_row.disposition)?;
    let mut match_found = None;
    for line in normative_trace_lines() {
        let columns = parse_trace_columns(line)?;
        if columns.source != source_name || columns.identifier != identifier {
            continue;
        }
        if match_found.is_some() {
            return Err(ConformanceError::InvalidNormativeRequirementRegistry);
        }
        let disposition = RequirementDisposition::parse(columns.disposition)?;
        if disposition != expected_disposition {
            return Err(ConformanceError::InvalidNormativeRequirementRegistry);
        }
        validate_trace_shape(disposition, &columns)?;
        match_found = Some(EuProfileRequirementControl {
            source,
            identifier: columns.identifier,
            applicability: columns.applicability,
            eu_profile_status: columns.eu_profile_status,
            ledger_enforcement: ledger_row.enforcement,
            evidence: RequirementTraceEvidence::from_columns(disposition, &columns),
        });
    }
    match_found.ok_or(ConformanceError::UnknownNormativeRequirement)
}

fn validate_eu_profile_requirement_registry_impl() -> Result<EuProfileRequirementSummary> {
    let mut summary = EuProfileRequirementSummary {
        cir_2024_2977: 0,
        cir_2024_2979: 0,
        cir_2024_2982: 0,
        etsi_part1_eu: 0,
        etsi_part2_eu: 0,
        etsi_part3_eu: 0,
        direct: 0,
        composed: 0,
        void: 0,
        total: 0,
    };
    for line in EU_PROFILE_LEDGER
        .lines()
        .filter(|line| !line.starts_with('#'))
    {
        let row = parse_ledger_row(line)?;
        let control = resolve_eu_profile_requirement(row.source, row.identifier)?;
        let expected_disposition = ledger_disposition(row.disposition)?;
        if control.evidence.disposition() != expected_disposition
            || control.ledger_enforcement() != row.enforcement
        {
            return Err(ConformanceError::InvalidNormativeRequirementRegistry);
        }
        increment_source(&mut summary, row.source)?;
        increment_disposition(&mut summary, row.disposition)?;
        summary.total = checked_increment(summary.total)?;
    }
    if summary
        == (EuProfileRequirementSummary {
            cir_2024_2977: 33,
            cir_2024_2979: 124,
            cir_2024_2982: 32,
            etsi_part1_eu: 9,
            etsi_part2_eu: 26,
            etsi_part3_eu: 5,
            direct: 154,
            composed: 57,
            void: 18,
            total: 229,
        })
    {
        Ok(summary)
    } else {
        Err(ConformanceError::InvalidNormativeRequirementRegistry)
    }
}

#[derive(Clone, Copy)]
struct LedgerRow<'a> {
    source: EuProfileSource,
    identifier: &'a str,
    disposition: &'a str,
    enforcement: &'a str,
}

fn parse_ledger_row(line: &'static str) -> Result<LedgerRow<'static>> {
    let mut columns = line.split('\t');
    let source = parse_source(next_column(&mut columns)?)?;
    let identifier = next_column(&mut columns)?;
    let disposition = next_column(&mut columns)?;
    let enforcement = next_column(&mut columns)?;
    if columns.next().is_some()
        || line.split('\t').count() != EU_LEDGER_COLUMN_COUNT
        || enforcement.is_empty()
        || enforcement.trim() != enforcement
        || enforcement.chars().any(char::is_control)
    {
        return Err(ConformanceError::InvalidNormativeRequirementRegistry);
    }
    validate_lookup_identifier(identifier)?;
    Ok(LedgerRow {
        source,
        identifier,
        disposition,
        enforcement,
    })
}

fn next_column<'a>(columns: &mut impl Iterator<Item = &'a str>) -> Result<&'a str> {
    columns
        .next()
        .ok_or(ConformanceError::InvalidNormativeRequirementRegistry)
}

fn parse_source(source: &str) -> Result<EuProfileSource> {
    match source {
        "CIR-2024-2977" => Ok(EuProfileSource::Cir2024_2977),
        "CIR-2024-2979" => Ok(EuProfileSource::Cir2024_2979),
        "CIR-2024-2982" => Ok(EuProfileSource::Cir2024_2982),
        "ETSI-119-472-1-EU" => Ok(EuProfileSource::Etsi119472Part1Eu),
        "ETSI-119-472-2-EU" => Ok(EuProfileSource::Etsi119472Part2Eu),
        "ETSI-119-472-3-EU" => Ok(EuProfileSource::Etsi119472Part3Eu),
        _ => Err(ConformanceError::InvalidNormativeRequirementRegistry),
    }
}

fn find_ledger_row(source: EuProfileSource, identifier: &str) -> Result<LedgerRow<'static>> {
    let mut match_found = None;
    for line in EU_PROFILE_LEDGER
        .lines()
        .filter(|line| !line.starts_with('#'))
    {
        let row = parse_ledger_row(line)?;
        if row.source != source || row.identifier != identifier {
            continue;
        }
        if match_found.is_some() {
            return Err(ConformanceError::InvalidNormativeRequirementRegistry);
        }
        match_found = Some(row);
    }
    match_found.ok_or(ConformanceError::UnknownNormativeRequirement)
}

fn ledger_disposition(value: &str) -> Result<RequirementDisposition> {
    match value {
        "direct" => Ok(RequirementDisposition::CodeAndComposedEvidence),
        "composed" => Ok(RequirementDisposition::ExternalEvidenceRequired),
        "void" => Ok(RequirementDisposition::NotApplicable),
        _ => Err(ConformanceError::InvalidNormativeRequirementRegistry),
    }
}

fn validate_trace_shape(
    disposition: RequirementDisposition,
    columns: &super::parse::TraceColumns<'_>,
) -> Result<()> {
    let valid = match disposition {
        RequirementDisposition::CodeAndComposedEvidence => {
            columns.code_path != "-"
                && columns.code_symbol != "-"
                && columns.test_path != "-"
                && columns.test_symbol != "-"
        }
        RequirementDisposition::ExternalEvidenceRequired => {
            columns.code_path == "-"
                && columns.code_symbol == "-"
                && columns.test_path == "-"
                && columns.test_symbol == "-"
                && columns.external_evidence != "-"
        }
        RequirementDisposition::NotApplicable => {
            columns.applicability.starts_with("not_applicable")
                && columns.code_path == "-"
                && columns.code_symbol == "-"
                && columns.test_path == "-"
                && columns.test_symbol == "-"
                && columns.external_evidence == "-"
        }
    };
    if valid && columns.justification != "-" {
        Ok(())
    } else {
        Err(ConformanceError::InvalidNormativeRequirementRegistry)
    }
}

fn increment_source(
    summary: &mut EuProfileRequirementSummary,
    source: EuProfileSource,
) -> Result<()> {
    let count = match source {
        EuProfileSource::Cir2024_2977 => &mut summary.cir_2024_2977,
        EuProfileSource::Cir2024_2979 => &mut summary.cir_2024_2979,
        EuProfileSource::Cir2024_2982 => &mut summary.cir_2024_2982,
        EuProfileSource::Etsi119472Part1Eu => &mut summary.etsi_part1_eu,
        EuProfileSource::Etsi119472Part2Eu => &mut summary.etsi_part2_eu,
        EuProfileSource::Etsi119472Part3Eu => &mut summary.etsi_part3_eu,
    };
    *count = checked_increment(*count)?;
    Ok(())
}

fn increment_disposition(summary: &mut EuProfileRequirementSummary, value: &str) -> Result<()> {
    let count = match value {
        "direct" => &mut summary.direct,
        "composed" => &mut summary.composed,
        "void" => &mut summary.void,
        _ => return Err(ConformanceError::InvalidNormativeRequirementRegistry),
    };
    *count = checked_increment(*count)?;
    Ok(())
}

fn checked_increment(value: u16) -> Result<u16> {
    value
        .checked_add(1)
        .ok_or(ConformanceError::InvalidNormativeRequirementRegistry)
}
