// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{AttestationCategory, CommonAttestationFacts, ConformanceError, Result};

pub(super) fn validate_sd_jwt(
    common: &CommonAttestationFacts<'_>,
    facts: &crate::SdJwtFacts<'_>,
) -> Result<()> {
    if facts.vct.trim().is_empty()
        || facts.vct != common.type_identifier
        || !facts.vct_integrity_valid
        || !facts.validity_claims_match
        || !facts.disclosure_algorithm_valid
    {
        return Err(ConformanceError::InvalidSdJwtProfile);
    }

    if common.selective_disclosure.is_some() && !facts.individual_claim_disclosure {
        return Err(ConformanceError::InvalidSdJwtProfile);
    }

    if common.holder_public_key_bound && !facts.confirmation_key_present {
        return Err(ConformanceError::InvalidSdJwtProfile);
    }

    if matches!(common.category, AttestationCategory::NaturalPersonPid)
        && (!facts.confirmation_key_present
            || !facts.confirmation_key_wscd_protected
            || !facts.protected_x5u_present
            || !facts.protected_x5t_s256_present)
    {
        return Err(ConformanceError::InvalidSdJwtProfile);
    }

    Ok(())
}

pub(super) fn validate_mdoc(
    common: &CommonAttestationFacts<'_>,
    facts: &crate::MdocFacts<'_>,
) -> Result<()> {
    if facts.doc_type.trim().is_empty()
        || facts.doc_type != common.type_identifier
        || facts.namespace.trim().is_empty()
        || !facts.deterministic_cbor
        || !facts.text_constraints_valid
        || !facts.date_constraints_valid
    {
        return Err(ConformanceError::InvalidMdocProfile);
    }

    if common.holder_public_key_bound && !facts.device_key_present {
        return Err(ConformanceError::InvalidMdocProfile);
    }

    if matches!(common.category, AttestationCategory::NaturalPersonPid)
        && (!facts.device_key_present
            || !facts.device_key_wscd_protected
            || !facts.protected_x5u_present
            || !facts.protected_x5t_sha256_present)
    {
        return Err(ConformanceError::InvalidMdocProfile);
    }

    Ok(())
}

pub(super) fn validate_json_ld(
    common: &CommonAttestationFacts<'_>,
    facts: &crate::JsonLdFacts,
) -> Result<()> {
    if !common.profile.context_uris.is_empty()
        && facts.vc_data_model_2
        && facts.context_and_type_valid
        && facts.credential_subject_valid
        && facts.enveloping_proof_valid
    {
        Ok(())
    } else {
        Err(ConformanceError::InvalidJsonLdProfile)
    }
}

pub(super) fn validate_x509_attribute_certificate(
    facts: &crate::X509AttributeCertificateFacts,
) -> Result<()> {
    if facts.syntax_valid && facts.mandatory_fields_valid && facts.extensions_valid {
        Ok(())
    } else {
        Err(ConformanceError::InvalidX509AttributeCertificateProfile)
    }
}
