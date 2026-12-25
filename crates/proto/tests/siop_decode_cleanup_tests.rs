// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Observe initialized string allocations at their live deallocation boundary.

#![cfg(feature = "generated")]
#![allow(unsafe_code, clippy::unwrap_used)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use reallyme_ssi_proto::generated::legacy_credential::{
    LegacySdJwtArtifact, LegacySdJwtDisclosure,
};
use reallyme_ssi_proto::generated::legacy_jades::{
    LegacyJadesProtectedHeader, LegacyTypedCertificateHeader,
};
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use reallyme_ssi_proto::generated::legacy_oauth::{
    LegacyAdditionalAuthorizationParameters, LegacyAttestationClientAuthentication,
    LegacyAttestationPopClaims, LegacyAuthorizationServerMetadata,
    LegacyClientAttestationBindingClaims, LegacyClientAttestationHeader, LegacyDpopClaims,
    LegacyDpopHeader, LegacyParRequest, LegacyParResponse, LegacyPkceChallenge,
};
use reallyme_ssi_proto::generated::legacy_siop::LegacySiopIdTokenClaims;
use reallyme_ssi_proto::generated::legacy_token_status::{
    LegacyTokenStatusListClaims, TokenStatusX5cProtectedHeader,
};
use serde::de::{value, IntoDeserializer, Visitor};
use serde::{Deserialize, Deserializer};

const MAX_OBSERVED_STRINGS: usize = 16;
static POINTERS: [AtomicUsize; MAX_OBSERVED_STRINGS] =
    [const { AtomicUsize::new(0) }; MAX_OBSERVED_STRINGS];
static LENGTHS: [AtomicUsize; MAX_OBSERVED_STRINGS] =
    [const { AtomicUsize::new(0) }; MAX_OBSERVED_STRINGS];
static REGISTERED: AtomicUsize = AtomicUsize::new(0);
static WIPED: AtomicUsize = AtomicUsize::new(0);
static RELEASED: AtomicUsize = AtomicUsize::new(0);

struct ObserveStrings;

#[global_allocator]
static ALLOCATOR: ObserveStrings = ObserveStrings;

// SAFETY: All allocation requests delegate to System unchanged. Observations
// cover only initialized string prefixes registered before ownership transfer.
unsafe impl GlobalAlloc for ObserveStrings {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Forward the allocator's original layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        for (slot, length) in POINTERS.iter().zip(&LENGTHS) {
            if slot
                .compare_exchange(pointer.addr(), 0, Relaxed, Relaxed)
                .is_ok()
            {
                let length = length.load(Relaxed);
                if length <= layout.size() {
                    // SAFETY: This registered initialized prefix is still live,
                    // with exclusive ownership at its deallocation boundary.
                    let bytes = unsafe { std::slice::from_raw_parts(pointer, length) };
                    if bytes.iter().all(|byte| *byte == 0) {
                        WIPED.fetch_add(1, Relaxed);
                    }
                }
                RELEASED.fetch_add(1, Relaxed);
            }
        }
        // SAFETY: The pointer and original layout came from System.
        unsafe { System.dealloc(pointer, layout) };
    }
}

enum Input {
    Text(String),
    Label(&'static str),
    Audiences(Vec<Input>),
    Object(Vec<(Input, Input)>),
    Integer(i64),
    Fail,
}

impl<'de> IntoDeserializer<'de, value::Error> for Input {
    type Deserializer = Self;

    fn into_deserializer(self) -> Self {
        self
    }
}

impl<'de> Deserializer<'de> for Input {
    type Error = value::Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self {
            Self::Label(label) => visitor.visit_borrowed_str(label),
            Self::Text(text) => {
                let slot = REGISTERED.fetch_add(1, Relaxed);
                LENGTHS.get(slot).unwrap().store(text.len(), Relaxed);
                POINTERS
                    .get(slot)
                    .unwrap()
                    .store(text.as_ptr().addr(), Relaxed);
                visitor.visit_string(text)
            }
            Self::Audiences(values) => {
                visitor.visit_seq(value::SeqDeserializer::new(values.into_iter()))
            }
            Self::Object(fields) => {
                visitor.visit_map(value::MapDeserializer::new(fields.into_iter()))
            }
            Self::Integer(number) => visitor.visit_i64(number),
            Self::Fail => Err(serde::de::Error::custom("injected decode failure")),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_some(self)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string bytes
        byte_buf unit unit_struct newtype_struct seq tuple tuple_struct
        map struct enum identifier ignored_any
    }
}

fn text(value: &str) -> Input {
    Input::Text(value.to_owned())
}

fn reset() {
    assert!(POINTERS.iter().all(|slot| slot.load(Relaxed) == 0));
    REGISTERED.store(0, Relaxed);
    RELEASED.store(0, Relaxed);
    WIPED.store(0, Relaxed);
}

#[test]
fn earlier_claims_and_partial_audiences_wipe_on_decode_failure() {
    // Independent control proves the observer distinguishes ordinary strings.
    drop(String::deserialize(text("ordinary control")).unwrap());
    assert_eq!(RELEASED.load(Relaxed), 1);
    assert_eq!(WIPED.load(Relaxed), 0);
    reset();

    let fields = vec![
        ("typ", text("rc-wrp+jwt")),
        (
            "x5c",
            Input::Audiences(vec![text("private certificate"), Input::Fail]),
        ),
    ];
    let decoder = value::MapDeserializer::<_, value::Error>::new(fields.into_iter());
    assert!(LegacyTypedCertificateHeader::deserialize(decoder).is_err());
    assert_eq!(REGISTERED.load(Relaxed), 2);
    assert_eq!(RELEASED.load(Relaxed), 2);
    assert_eq!(WIPED.load(Relaxed), 2);
    reset();

    let fields = vec![
        ("alg", text("ES256")),
        (
            "sigX5ts",
            Input::Audiences(vec![
                Input::Object(vec![
                    (Input::Label("digAlg"), text("sha-256")),
                    (Input::Label("digVal"), text("private digest")),
                ]),
                Input::Object(vec![
                    (Input::Label("digAlg"), text("sha-384")),
                    (Input::Label("digVal"), Input::Fail),
                ]),
            ]),
        ),
    ];
    let decoder = value::MapDeserializer::<_, value::Error>::new(fields.into_iter());
    assert!(LegacyJadesProtectedHeader::deserialize(decoder).is_err());
    assert_eq!(REGISTERED.load(Relaxed), 4);
    assert_eq!(RELEASED.load(Relaxed), 4);
    assert_eq!(WIPED.load(Relaxed), 4);
    reset();

    let fields = vec![
        ("alg", text("ES256")),
        (
            "x5c",
            Input::Audiences(vec![text("private certificate"), Input::Fail]),
        ),
    ];
    let decoder = value::MapDeserializer::<_, value::Error>::new(fields.into_iter());
    assert!(LegacyJadesProtectedHeader::deserialize(decoder).is_err());
    assert_eq!(REGISTERED.load(Relaxed), 2);
    assert_eq!(RELEASED.load(Relaxed), 2);
    assert_eq!(WIPED.load(Relaxed), 2);
    reset();

    let fields = vec![
        ("salt_b64u", text("private salt")),
        ("key", text("private claim name")),
        (
            "value",
            Input::Audiences(vec![text("private value"), Input::Fail]),
        ),
    ];
    let decoder = value::MapDeserializer::<_, value::Error>::new(fields.into_iter());
    assert!(LegacySdJwtDisclosure::deserialize(decoder).is_err());
    assert_eq!(REGISTERED.load(Relaxed), 3);
    assert_eq!(RELEASED.load(Relaxed), 3);
    assert_eq!(WIPED.load(Relaxed), 3);
    reset();

    let fields = vec![
        ("issuer_signed_jwt", text("private issuer JWT")),
        (
            "disclosures",
            Input::Audiences(vec![text("private disclosure")]),
        ),
        (
            "records",
            Input::Audiences(vec![
                Input::Object(vec![
                    (Input::Label("path"), text("first private path")),
                    (Input::Label("encoded"), text("first encoded disclosure")),
                    (Input::Label("digest"), text("first digest")),
                ]),
                Input::Object(vec![
                    (Input::Label("path"), text("later private path")),
                    (Input::Label("encoded"), Input::Fail),
                ]),
            ]),
        ),
    ];
    let decoder = value::MapDeserializer::<_, value::Error>::new(fields.into_iter());
    assert!(LegacySdJwtArtifact::deserialize(decoder).is_err());
    assert_eq!(REGISTERED.load(Relaxed), 6);
    assert_eq!(RELEASED.load(Relaxed), 6);
    assert_eq!(WIPED.load(Relaxed), 6);
    reset();

    let fields = vec![
        ("typ", text("dpop+jwt")),
        ("alg", text("ES256")),
        (
            "jwk",
            Input::Object(vec![
                (text("early key"), text("private value")),
                (
                    text("later key"),
                    Input::Audiences(vec![text("partial value"), Input::Fail]),
                ),
            ]),
        ),
    ];
    let decoder = value::MapDeserializer::<_, value::Error>::new(fields.into_iter());
    assert!(LegacyDpopHeader::deserialize(decoder).is_err());
    assert_eq!(REGISTERED.load(Relaxed), 6);
    assert_eq!(RELEASED.load(Relaxed), 6);
    assert_eq!(WIPED.load(Relaxed), 6);
    reset();

    let fields = vec![
        (text("same key"), text("old private value")),
        (text("same key"), text("new private value")),
    ];
    let decoder = value::MapDeserializer::<_, value::Error>::new(fields.into_iter());
    // Both decoded keys and the first value must wipe. The duplicate
    // value must never be requested from the input.
    assert!(LegacyJsonValue::deserialize(decoder).is_err());
    assert_eq!(REGISTERED.load(Relaxed), 3);
    assert_eq!(RELEASED.load(Relaxed), 3);
    assert_eq!(WIPED.load(Relaxed), 3);
    reset();

    let fields = vec![
        ("sub", text("private client")),
        (
            "cnf",
            Input::Object(vec![(Input::Label("jwk"), Input::Fail)]),
        ),
    ];
    let decoder = value::MapDeserializer::<_, value::Error>::new(fields.into_iter());
    assert!(LegacyClientAttestationBindingClaims::deserialize(decoder).is_err());
    assert_eq!(REGISTERED.load(Relaxed), 1);
    assert_eq!(RELEASED.load(Relaxed), 1);
    assert_eq!(WIPED.load(Relaxed), 1);
    reset();

    for partial_audience in [false, true] {
        let mut audiences = vec![text("first audience"), text("second audience")];
        if partial_audience {
            audiences.push(Input::Fail);
        }
        let fields = vec![
            ("iss", text("private issuer")),
            ("sub", text("private subject")),
            ("aud", Input::Audiences(audiences)),
            ("nonce", text("private nonce")),
            ("iat", Input::Integer(1)),
            ("exp", Input::Fail),
        ];
        let decoder = value::MapDeserializer::<_, value::Error>::new(fields.into_iter());
        assert!(LegacySiopIdTokenClaims::deserialize(decoder).is_err());
        let expected = if partial_audience { 4 } else { 5 };
        assert_eq!(REGISTERED.load(Relaxed), expected);
        assert_eq!(RELEASED.load(Relaxed), expected);
        assert_eq!(WIPED.load(Relaxed), expected);
        reset();
    }

    let fields = vec![
        ("sub", text("private status list")),
        ("iat", Input::Integer(1)),
        ("status_list", Input::Fail),
    ];
    let decoder = value::MapDeserializer::<_, value::Error>::new(fields.into_iter());
    assert!(LegacyTokenStatusListClaims::deserialize(decoder).is_err());
    assert_eq!(REGISTERED.load(Relaxed), 1);
    assert_eq!(RELEASED.load(Relaxed), 1);
    assert_eq!(WIPED.load(Relaxed), 1);
    reset();

    let fields = vec![
        ("alg", text("ES256")),
        ("typ", text("statuslist+jwt")),
        (
            "x5c",
            Input::Audiences(vec![text("encoded private certificate"), Input::Fail]),
        ),
    ];
    let decoder = value::MapDeserializer::<_, value::Error>::new(fields.into_iter());
    assert!(TokenStatusX5cProtectedHeader::deserialize(decoder).is_err());
    assert_eq!(REGISTERED.load(Relaxed), 3);
    assert_eq!(RELEASED.load(Relaxed), 3);
    assert_eq!(WIPED.load(Relaxed), 3);
    reset();

    let fields = vec![
        ("issuer", text("private issuer")),
        (
            "response_types_supported",
            Input::Audiences(vec![text("private response type"), Input::Fail]),
        ),
    ];
    let decoder = value::MapDeserializer::<_, value::Error>::new(fields.into_iter());
    assert!(LegacyAuthorizationServerMetadata::deserialize(decoder).is_err());
    assert_eq!(REGISTERED.load(Relaxed), 2);
    assert_eq!(RELEASED.load(Relaxed), 2);
    assert_eq!(WIPED.load(Relaxed), 2);
    reset();

    let fields = vec![
        ("typ", text("attestation type")),
        ("alg", text("ES256")),
        ("kid", text("private key identifier")),
        (
            "crit",
            Input::Audiences(vec![text("private directive"), Input::Fail]),
        ),
    ];
    let decoder = value::MapDeserializer::<_, value::Error>::new(fields.into_iter());
    assert!(LegacyClientAttestationHeader::deserialize(decoder).is_err());
    assert_eq!(REGISTERED.load(Relaxed), 4);
    assert_eq!(RELEASED.load(Relaxed), 4);
    assert_eq!(WIPED.load(Relaxed), 4);
    reset();

    let fields = vec![
        ("jti", text("private proof id")),
        ("htm", text("POST")),
        ("htu", text("private URI")),
        ("iat", Input::Fail),
    ];
    let decoder = value::MapDeserializer::<_, value::Error>::new(fields.into_iter());
    assert!(LegacyDpopClaims::deserialize(decoder).is_err());
    assert_eq!(REGISTERED.load(Relaxed), 3);
    assert_eq!(RELEASED.load(Relaxed), 3);
    assert_eq!(WIPED.load(Relaxed), 3);
    reset();

    let fields = vec![
        ("aud", text("private audience")),
        ("jti", text("private proof id")),
        ("iat", Input::Fail),
    ];
    let decoder = value::MapDeserializer::<_, value::Error>::new(fields.into_iter());
    assert!(LegacyAttestationPopClaims::deserialize(decoder).is_err());
    assert_eq!(REGISTERED.load(Relaxed), 2);
    assert_eq!(RELEASED.load(Relaxed), 2);
    assert_eq!(WIPED.load(Relaxed), 2);
    reset();

    let fields = vec![
        ("code_challenge", text("private challenge")),
        ("code_challenge_method", Input::Fail),
    ];
    let decoder = value::MapDeserializer::<_, value::Error>::new(fields.into_iter());
    assert!(LegacyPkceChallenge::deserialize(decoder).is_err());
    assert_eq!(REGISTERED.load(Relaxed), 1);
    assert_eq!(RELEASED.load(Relaxed), 1);
    assert_eq!(WIPED.load(Relaxed), 1);
    reset();

    let fields = vec![
        ("request_uri", text("private request")),
        ("expires_in", Input::Fail),
    ];
    let decoder = value::MapDeserializer::<_, value::Error>::new(fields.into_iter());
    assert!(LegacyParResponse::deserialize(decoder).is_err());
    assert_eq!(REGISTERED.load(Relaxed), 1);
    assert_eq!(RELEASED.load(Relaxed), 1);
    assert_eq!(WIPED.load(Relaxed), 1);
    reset();

    let fields = vec![
        ("client_attestation", text("private JWT")),
        ("client_attestation_pop", Input::Fail),
    ];
    let decoder = value::MapDeserializer::<_, value::Error>::new(fields.into_iter());
    assert!(LegacyAttestationClientAuthentication::deserialize(decoder).is_err());
    assert_eq!(REGISTERED.load(Relaxed), 1);
    assert_eq!(RELEASED.load(Relaxed), 1);
    assert_eq!(WIPED.load(Relaxed), 1);
    reset();

    let fields = vec![
        ("client_id", text("private client")),
        ("response_type", text("code")),
        ("state", Input::Fail),
    ];
    let decoder = value::MapDeserializer::<_, value::Error>::new(fields.into_iter());
    assert!(LegacyParRequest::deserialize(decoder).is_err());
    assert_eq!(REGISTERED.load(Relaxed), 2);
    assert_eq!(RELEASED.load(Relaxed), 2);
    assert_eq!(WIPED.load(Relaxed), 2);
    reset();

    let fields = vec![
        (text("private key"), text("private value")),
        (text("later key"), Input::Fail),
    ];
    let decoder = value::MapDeserializer::<_, value::Error>::new(fields.into_iter());
    assert!(LegacyAdditionalAuthorizationParameters::deserialize(decoder).is_err());
    assert_eq!(REGISTERED.load(Relaxed), 3);
    assert_eq!(RELEASED.load(Relaxed), 3);
    assert_eq!(WIPED.load(Relaxed), 3);
    reset();
}
