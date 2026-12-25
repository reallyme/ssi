// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Observe live initialized allocations before their allocator releases them.

#![cfg(all(not(target_arch = "wasm32"), feature = "mdoc-crypto"))]
#![allow(unsafe_code, clippy::unwrap_used)]

use reallyme_ssi_proto::generated::legacy_mdoc as wire;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

const MARKER: &str = "private-cleanup-regression-83bd5f";
static OBSERVE: AtomicBool = AtomicBool::new(false);
static UNWIPED: AtomicUsize = AtomicUsize::new(0);
struct ObserveRelease;
#[global_allocator]
static ALLOCATOR: ObserveRelease = ObserveRelease;

// SAFETY: Requests use System with their unchanged layout and ownership.
// Every byte is initialized on allocation, including padding. Inspection occurs
// only while the allocation is live and exclusively owned for deallocation.
unsafe impl GlobalAlloc for ObserveRelease {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Forward the caller's valid allocation layout unchanged.
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            // SAFETY: System returned this writable allocation of layout.size().
            unsafe { pointer.write_bytes(0, layout.size()) };
        }
        pointer
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        if OBSERVE.load(Relaxed) {
            // SAFETY: This allocation is live, initialized, and exclusively
            // owned for deallocation; no bytes are inspected after release.
            let bytes = unsafe { std::slice::from_raw_parts(pointer, layout.size()) };
            if bytes
                .windows(MARKER.len())
                .any(|window| window == MARKER.as_bytes())
            {
                UNWIPED.fetch_add(1, Relaxed);
            }
        }
        // SAFETY: The original pointer/layout pair belongs to System.
        unsafe { System.dealloc(pointer, layout) };
    }
    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let Ok(next) = Layout::from_size_align(size, layout.align()) else {
            return std::ptr::null_mut();
        };
        // SAFETY: The new layout is validated above, and alloc initializes it.
        let replacement = unsafe { self.alloc(next) };
        if !replacement.is_null() {
            // SAFETY: Distinct live allocations do not overlap. Copy length
            // is bounded by both layouts; the old allocation remains owned.
            unsafe { std::ptr::copy_nonoverlapping(pointer, replacement, size.min(layout.size())) };
            // SAFETY: Retire the original allocation with its original layout.
            unsafe { self.dealloc(pointer, layout) };
        }
        replacement
    }
}

fn releases(operation: impl FnOnce()) -> usize {
    UNWIPED.store(0, Relaxed);
    OBSERVE.store(true, Relaxed);
    operation();
    OBSERVE.store(false, Relaxed);
    UNWIPED.load(Relaxed)
}

fn binary_cleanup<M: buffa::Message + zeroize::ZeroizeOnDrop + std::fmt::Debug>(value: M) {
    let bytes = value.encode_to_vec();
    assert!(!format!("{value:?}").contains(MARKER));
    assert_eq!(releases(|| drop(M::decode_from_slice(&bytes))), 0);
    let mut truncated = bytes.clone();
    truncated.push(0x80);
    assert_eq!(
        releases(|| assert!(M::decode_from_slice(&truncated).is_err())),
        0
    );
    assert_eq!(releases(|| drop(value)), 0);
}

#[test]
fn legacy_json_and_generated_binary_clear_successful_and_partial_decodes() {
    use reallyme_mdoc::{
        DeviceKeyAuthorizations, IssuerSigned, IssuerSignedItem, MdocDeviceResponse,
        MdocIdentifierList, MdocStatus, MdocStatusExtension, MdocStatusList,
    };
    use reallyme_ssi_proto::generated::legacy_mdoc as w;
    assert!(releases(|| drop(std::hint::black_box(MARKER.to_owned()))) > 0);
    let item = format!(
        r#"{{"digest_id":1,"random":[],"element_identifier":"{MARKER}","element_value_cbor":[]}}"#
    );
    assert_eq!(
        releases(|| drop(
            serde_json::from_str::<wire::IssuerSignedItem>(&item)
                .map_err(|_| ())
                .and_then(|record| IssuerSignedItem::try_from(&record).map_err(|_| ()))
                .unwrap()
        )),
        0
    );
    let item_bad = format!(
        r#"{{"digest_id":1,"random":[],"element_identifier":"{MARKER}","element_value_cbor":[256]}}"#
    );
    assert_eq!(
        releases(
            || assert!(serde_json::from_str::<wire::IssuerSignedItem>(&item_bad)
                .map_err(|_| ())
                .and_then(|record| IssuerSignedItem::try_from(&record).map_err(|_| ()))
                .is_err())
        ),
        0
    );
    let authorizations =
        format!(r#"{{"name_spaces":["{MARKER}"],"data_elements":{{"{MARKER}":["{MARKER}"]}}}}"#);
    assert_eq!(
        releases(|| drop(
            serde_json::from_str::<wire::DeviceKeyAuthorizations>(&authorizations)
                .map_err(|_| ())
                .and_then(|record| DeviceKeyAuthorizations::try_from(&record).map_err(|_| ()))
                .unwrap()
        )),
        0
    );
    let authorizations_bad = format!(
        r#"{{"name_spaces":["{MARKER}"],"data_elements":{{"{MARKER}":["{MARKER}",null]}}}}"#
    );
    assert_eq!(
        releases(
            || assert!(
                serde_json::from_str::<wire::DeviceKeyAuthorizations>(&authorizations_bad)
                    .map_err(|_| ())
                    .and_then(|record| DeviceKeyAuthorizations::try_from(&record).map_err(|_| ()))
                    .is_err()
            )
        ),
        0
    );
    let numbers = MARKER
        .as_bytes()
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let issuer = format!(
        r#"{{"name_spaces":{{"{MARKER}":[{{"tag":24,"bstr":[{numbers}]}}]}},"issuer_auth":[]}}"#
    );
    assert_eq!(
        releases(|| drop(
            serde_json::from_str::<wire::IssuerSigned>(&issuer)
                .map_err(|_| ())
                .and_then(|record| IssuerSigned::try_from(&record).map_err(|_| ()))
                .unwrap()
        )),
        0
    );
    let issuer_bad = format!(
        r#"{{"name_spaces":{{"{MARKER}":[{{"tag":24,"bstr":[{numbers}]}},{{"tag":24,"bstr":[null]}}]}},"issuer_auth":[]}}"#
    );
    assert_eq!(
        releases(
            || assert!(serde_json::from_str::<wire::IssuerSigned>(&issuer_bad)
                .map_err(|_| ())
                .and_then(|record| IssuerSigned::try_from(&record).map_err(|_| ()))
                .is_err())
        ),
        0
    );
    let response_bad = format!(
        r#"{{"version":"{MARKER}","documents":[{{"doc_type":"{MARKER}","issuer_signed":{{"doc_type":"{MARKER}","issuer_signed":{issuer}}},"device_signed":{{"name_spaces_cbor":[],"device_auth":[]}}}}],"status":null}}"#
    );
    assert_eq!(
        releases(|| assert!(
            serde_json::from_str::<wire::MdocDeviceResponse>(&response_bad)
                .map_err(|_| ())
                .and_then(|record| MdocDeviceResponse::try_from(&record).map_err(|_| ()))
                .is_err()
        )),
        0
    );
    // These failures occur after generated decoding, in the domain constructor.
    // The invalid URI's leading space rejects it before third-party URL parsing.
    let invalid_uri = format!(" {MARKER}");
    let list = format!(r#"{{"idx":0,"uri":"{invalid_uri}","certificate":[{numbers}]}}"#);
    assert_eq!(
        releases(
            || assert!(serde_json::from_str::<wire::MdocStatusList>(&list)
                .map_err(|_| ())
                .and_then(|record| MdocStatusList::try_from(&record).map_err(|_| ()))
                .is_err())
        ),
        0
    );
    let identifiers = format!(r#"{{"id":[{numbers}],"uri":"{invalid_uri}","certificate":null}}"#);
    assert_eq!(
        releases(|| assert!(
            serde_json::from_str::<wire::MdocIdentifierList>(&identifiers)
                .map_err(|_| ())
                .and_then(|record| MdocIdentifierList::try_from(&record).map_err(|_| ()))
                .is_err()
        )),
        0
    );
    let extension = format!(r#"{{"name":"{MARKER}","value_cbor":[255]}}"#);
    assert_eq!(
        releases(|| assert!(
            serde_json::from_str::<wire::MdocStatusExtension>(&extension)
                .map_err(|_| ())
                .and_then(|record| MdocStatusExtension::try_from(&record).map_err(|_| ()))
                .is_err()
        )),
        0
    );
    let status = format!(
        r#"{{"extensions":[{{"name":"{MARKER}","value_cbor":[246]}},{{"name":"{MARKER}","value_cbor":[246]}}]}}"#
    );
    assert_eq!(
        releases(|| assert!(serde_json::from_str::<wire::MdocStatus>(&status)
            .map_err(|_| ())
            .and_then(|record| MdocStatus::try_from(&record).map_err(|_| ()))
            .is_err())),
        0
    );

    let bytes = w::Octets::default().with_value(MARKER.as_bytes().to_vec());
    let mut texts = w::TextList::default();
    texts.values.push(MARKER.to_owned().into());
    let item = w::IssuerSignedItemBytes::default().with_bstr(bytes.clone());
    let mut items = w::IssuerItemList::default();
    items.items.push(item.clone());
    let mut namespaces = w::IssuerNameSpaces::default();
    namespaces
        .entries
        .insert(MARKER.to_owned().into(), items.clone());
    let mut digests = w::DigestMap::default();
    digests.entries.insert(1, bytes.clone());
    let mut values = w::ValueDigests::default();
    values
        .entries
        .insert(MARKER.to_owned().into(), digests.clone());
    let mut elements = w::ElementAuthorizations::default();
    elements
        .entries
        .insert(MARKER.to_owned().into(), texts.clone());
    let selection = w::IssuerNamespaceSelection::default().with_namespace(MARKER.to_owned());
    let mut selections = w::NamespaceSelections::default();
    selections.values.push(selection.clone());
    binary_cleanup(bytes.clone());
    binary_cleanup(texts);
    binary_cleanup(items);
    binary_cleanup(namespaces.clone());
    binary_cleanup(digests);
    binary_cleanup(values.clone());
    binary_cleanup(elements.clone());
    binary_cleanup(selections);
    binary_cleanup(w::IssuerSignedItem::default().with_element_identifier(MARKER.to_owned()));
    binary_cleanup(item);
    binary_cleanup(w::ValidityInfo::default());
    binary_cleanup(w::DeviceKeyInfo::default().with_device_key_cose_key_cbor(bytes.clone()));
    binary_cleanup(w::DeviceKeyAuthorizations::default().with_data_elements(elements));
    binary_cleanup(
        w::MobileSecurityObject::default()
            .with_doc_type(MARKER.to_owned())
            .with_value_digests(values),
    );
    binary_cleanup(w::IssuerSigned::default().with_name_spaces(namespaces));
    binary_cleanup(w::MdocIssuerSignedDocument::default().with_doc_type(MARKER.to_owned()));
    binary_cleanup(w::MdocDeviceResponse::default().with_version(MARKER.to_owned()));
    binary_cleanup(w::MdocDeviceDocument::default().with_doc_type(MARKER.to_owned()));
    binary_cleanup(w::MdocDeviceSigned::default().with_device_auth(bytes.clone()));
    binary_cleanup(w::MdocIssueConfig::default().with_doc_type(MARKER.to_owned()));
    binary_cleanup(w::MdocElement::default().with_namespace(MARKER.to_owned()));
    binary_cleanup(
        w::IssuedMdoc::default()
            .with_document(w::MdocIssuerSignedDocument::default().with_doc_type(MARKER.to_owned())),
    );
    binary_cleanup(selection);
    binary_cleanup(
        w::BuildMdocDeviceResponseInput::default().with_session_transcript_cbor(bytes.clone()),
    );
    binary_cleanup(
        w::MdocStatus::default()
            .with_status_list(w::MdocStatusList::default().with_uri(MARKER.to_owned())),
    );
    binary_cleanup(w::MdocStatusExtension::default().with_name(MARKER.to_owned()));
    binary_cleanup(w::MdocStatusList::default().with_uri(MARKER.to_owned()));
    binary_cleanup(w::MdocIdentifierList::default().with_identifier(bytes));
    use reallyme_ssi_proto::generated::legacy_did_attestation::{
        LegacyDataIntegrityHeader, LegacyDataIntegrityPayload,
    };
    binary_cleanup(
        LegacyDataIntegrityPayload::default()
            .with_current_core(MARKER.to_owned())
            .with_created(MARKER.to_owned()),
    );
    binary_cleanup(LegacyDataIntegrityHeader::default().with_alg(MARKER.to_owned()));
}
