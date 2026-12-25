// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

include!("generated/did_web_providers_api.rs");

fn resolve_did_web_with_provider_impl<P: DidProvider + ?Sized>(
    provider: &P,
    did: &str,
) -> Result<DidWebProviderResolution, DidApiError> {
    let identifier = parse_did_web(did).map_err(DidApiError::from)?;
    let result = provider.resolve_did_web(identifier.as_str())?;
    if result
        .document
        .as_ref()
        .is_some_and(|document| document.id() != Some(identifier.as_str()))
    {
        return Err(DidApiError::DidWeb(
            DidWebErrorReason::DocumentIdentifierMismatch,
        ));
    }
    let valid = match result.deactivation_status {
        DidDeactivationStatus::Active => result.document.is_some() && result.media_type.is_some(),
        DidDeactivationStatus::Absent => result.document.is_none() && result.media_type.is_none(),
        DidDeactivationStatus::Deactivated => false,
    };
    if !valid {
        return Err(DidApiError::ResolutionResultInvalid);
    }
    Ok(result)
}

fn create_did_web_with_provider_impl<P: DidProvider + ?Sized>(
    provider: &P,
    did: &str,
    document: &DidWebDocument,
) -> Result<DidWebDocument, DidApiError> {
    let identifier = parse_did_web(did).map_err(DidApiError::from)?;
    if document.id() != Some(identifier.as_str()) {
        return Err(DidApiError::DidWeb(
            DidWebErrorReason::DocumentIdentifierMismatch,
        ));
    }
    let created = provider.create_did_web(identifier.as_str(), document)?;
    if created.id() != Some(identifier.as_str()) {
        return Err(DidApiError::DidWeb(
            DidWebErrorReason::DocumentIdentifierMismatch,
        ));
    }
    Ok(created)
}

fn update_did_web_with_provider_impl<P: DidProvider + ?Sized>(
    provider: &P,
    did: &str,
    document: &DidWebDocument,
) -> Result<DidWebDocument, DidApiError> {
    let identifier = parse_did_web(did).map_err(DidApiError::from)?;
    if document.id() != Some(identifier.as_str()) {
        return Err(DidApiError::DidWeb(
            DidWebErrorReason::DocumentIdentifierMismatch,
        ));
    }
    let updated = provider.update_did_web(identifier.as_str(), document)?;
    if updated.id() != Some(identifier.as_str()) {
        return Err(DidApiError::DidWeb(
            DidWebErrorReason::DocumentIdentifierMismatch,
        ));
    }
    Ok(updated)
}

fn deactivate_did_web_with_provider_impl<P: DidProvider + ?Sized>(
    provider: &P,
    did: &str,
) -> Result<(), DidApiError> {
    let identifier = parse_did_web(did).map_err(DidApiError::from)?;
    provider.deactivate_did_web(identifier.as_str())
}
