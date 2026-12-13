// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! EBSI registry request admission and response correlation.

use core::cell::RefCell;

use reallyme_did_api::{
    resolve::{resolve_did_ebsi_with_provider, MAX_DID_RESOLUTION_IDENTIFIER_BYTES},
    DidApiError, DidProvider, DidResolutionResult, DidResolveRequest,
};
use reallyme_did_method_ebsi::{
    DidEbsiResolution, DidEbsiResolutionAssurance, DidEbsiResolutionStatus, DidEbsiResolveRequest,
};

const DID: &str = "did:ebsi:zub5ZZUfHLLptCduwEy8xRj";
const VERSION_TIME: &str = "2026-02-01T02:00:00+02:00";

struct RegistryProvider {
    requests: RefCell<Vec<DidEbsiResolveRequest>>,
    assurance: DidEbsiResolutionAssurance,
}

impl RegistryProvider {
    fn new(assurance: DidEbsiResolutionAssurance) -> Self {
        Self {
            requests: RefCell::default(),
            assurance,
        }
    }
}

impl DidProvider for RegistryProvider {
    fn resolve_did(&self, _request: DidResolveRequest) -> Result<DidResolutionResult, DidApiError> {
        Err(DidApiError::ProviderCapabilityUnsupported)
    }

    fn resolve_did_ebsi(
        &self,
        request: DidEbsiResolveRequest,
    ) -> Result<DidEbsiResolution, DidApiError> {
        self.requests.borrow_mut().push(request);
        Ok(DidEbsiResolution {
            document: None,
            registry_metadata: None,
            status: DidEbsiResolutionStatus::Absent,
            retrieved_at: None,
            resolver: None,
            assurance_achieved: Some(self.assurance),
        })
    }
}

fn request(version_id: Option<&str>, version_time: Option<&str>) -> DidResolveRequest {
    DidResolveRequest {
        did: DID.into(),
        version_id: version_id.map(str::to_owned),
        version_time: version_time.map(str::to_owned),
        minimum_version_sequence: None,
        trusted_head: None,
        assurance: None,
        freshness: None,
    }
}

#[test]
fn invalid_ebsi_selectors_never_reach_the_registry() {
    let provider = RegistryProvider::new(DidEbsiResolutionAssurance::ChainVerified);
    let oversized_time = format!(
        "2026-02-01T00:00:00.{}Z",
        "0".repeat(MAX_DID_RESOLUTION_IDENTIFIER_BYTES),
    );
    let invalid_requests = [
        request(None, Some("")),
        request(None, Some("2026-02-01T00:00:00")),
        request(None, Some("2026-02-30T00:00:00Z")),
        request(None, Some(&oversized_time)),
        request(Some("version-7"), Some(VERSION_TIME)),
        request(Some(""), None),
    ];
    for request in invalid_requests {
        assert!(matches!(
            resolve_did_ebsi_with_provider(&provider, &request),
            Err(DidApiError::DidEbsiDocumentInvalid),
        ));
        assert_eq!(provider.requests.borrow().len(), 0);
    }
}

#[test]
fn invalid_ebsi_identifier_never_reaches_the_registry() {
    let provider = RegistryProvider::new(DidEbsiResolutionAssurance::ChainVerified);
    let mut request = request(None, Some(VERSION_TIME));
    request.did = "did:ebsi:".into();

    assert!(matches!(
        resolve_did_ebsi_with_provider(&provider, &request),
        Err(DidApiError::InvalidDid),
    ));
    assert_eq!(provider.requests.borrow().len(), 0);
}

#[test]
fn valid_ebsi_time_selector_is_forwarded_once() -> Result<(), DidApiError> {
    let provider = RegistryProvider::new(DidEbsiResolutionAssurance::ChainVerified);
    let request = request(None, Some(VERSION_TIME));

    let result = resolve_did_ebsi_with_provider(&provider, &request)?;

    assert_eq!(result.status, DidEbsiResolutionStatus::Absent);
    let requests = provider.requests.borrow();
    assert_eq!(requests.len(), 1);
    assert!(requests.first().is_some_and(|forwarded| {
        forwarded.did == DID
            && forwarded.version_id.is_none()
            && forwarded.version_time.as_deref() == Some(VERSION_TIME)
    }));
    Ok(())
}

#[test]
fn historical_ebsi_response_still_requires_chain_assurance() {
    let provider = RegistryProvider::new(DidEbsiResolutionAssurance::AttestationVerified);
    let request = request(None, Some(VERSION_TIME));

    assert!(matches!(
        resolve_did_ebsi_with_provider(&provider, &request),
        Err(DidApiError::DidEbsiTimelineInvalid),
    ));
    assert_eq!(provider.requests.borrow().len(), 1);
}
