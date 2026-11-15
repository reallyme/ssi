// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use ciborium::value::Value;
use reallyme_cose::{
    cose_sign1_with_signature_algorithm_and_external_aad, CoseSign1EncodeOptions,
    CoseSignatureAlgorithm, CoseType, X5ChainHeaderPlacement,
};
use reallyme_credential_status::{
    build_token_status_list_payload, verify_identifier_list_cwt_with_x5chain,
    verify_token_status_list_cwt_with_x5chain, TokenStatusBits, TokenStatusListError,
    TokenStatusListFreshnessPolicy, VerifiedIdentifierList, VerifiedTokenStatusList,
};
use zeroize::Zeroizing;

pub const NOW: u64 = 1_800_000_100;
pub const URI: &str = "https://issuer.example/status/1";
pub const STATUS_TYPE: &str = "application/statuslist+cwt";
pub const IDENTIFIER_TYPE: &str = "application/identifierlist+cwt";

pub fn bytes(value: &Value) -> Zeroizing<Vec<u8>> {
    let mut output = Zeroizing::new(Vec::new());
    ciborium::ser::into_writer(value, &mut *output).unwrap();
    output
}
pub fn text(value: &str) -> Value {
    Value::Text(value.into())
}
pub fn integer(value: u64) -> Value {
    Value::Integer(value.into())
}
pub fn claim(label: u64, value: Value) -> (Value, Value) {
    (integer(label), value)
}
pub fn status(bits: u64) -> Value {
    let payload =
        build_token_status_list_payload(&[0, 1, 0, 1], TokenStatusBits::One, None).unwrap();
    let compressed = reallyme_codec::base64url::base64url_to_bytes(&payload.lst).unwrap();
    Value::Map(vec![
        (text("bits"), integer(bits)),
        (text("lst"), Value::Bytes(compressed)),
    ])
}
pub fn identifiers(values: Vec<(Value, Value)>) -> Value {
    Value::Map(vec![(text("identifiers"), Value::Map(values))])
}
pub fn metadata() -> Value {
    Value::Map(vec![(text("reason"), integer(1))])
}
pub fn claims(label: u64, list: Value) -> Value {
    Value::Map(vec![
        claim(2, text(URI)),
        claim(6, integer(NOW - 100)),
        claim(4, integer(NOW + 1000)),
        claim(65_534, integer(300)),
        claim(label, list),
    ])
}
pub fn replace(map: &mut Value, label: u64, value: Value) {
    for (key, target) in map.as_map_mut().unwrap() {
        if *key == integer(label) {
            *target = value;
            return;
        }
    }
    map.as_map_mut().unwrap().push(claim(label, value));
}
pub fn remove(map: &mut Value, label: u64) {
    map.as_map_mut()
        .unwrap()
        .retain(|(key, _)| *key != integer(label));
}

pub struct Fixture {
    pub public: Zeroizing<Vec<u8>>,
    pub private: Zeroizing<Vec<u8>>,
    pub chain: Zeroizing<Vec<Vec<u8>>>,
}
impl Fixture {
    pub fn new() -> Self {
        let mut secret = Zeroizing::new([0; 32]);
        secret[31] = 2;
        let (public, private) =
            reallyme_crypto::dispatch::derive_keypair(reallyme_crypto::Algorithm::P256, &*secret)
                .unwrap();
        // Opaque synthetic path entries. Resolver tests represent deployment
        // trust; these fixtures make no claim of X.509 path interoperability.
        Self {
            public: Zeroizing::new(public),
            private,
            chain: Zeroizing::new(vec![vec![0x30, 3, 2, 1, 1], vec![0x30, 3, 2, 1, 2]]),
        }
    }
    pub fn options(&self, media_type: &str) -> CoseSign1EncodeOptions {
        CoseSign1EncodeOptions::tagged()
            .with_max_cose_sign1_bytes(reallyme_credential_status::MAX_TOKEN_STATUS_CWT_BYTES)
            .with_x5chain_der(self.chain.to_vec())
            .with_x5chain_header_placement(X5ChainHeaderPlacement::Protected)
            .with_protected_type(CoseType::MediaType(media_type.to_owned().into()))
    }
    pub fn sign(&self, claims: &Value, media_type: &str) -> Zeroizing<Vec<u8>> {
        self.sign_bytes(&bytes(claims), self.options(media_type))
    }
    pub fn sign_bytes(
        &self,
        payload: &[u8],
        options: CoseSign1EncodeOptions,
    ) -> Zeroizing<Vec<u8>> {
        cose_sign1_with_signature_algorithm_and_external_aad(
            CoseSignatureAlgorithm::Es256,
            payload,
            &self.private,
            None,
            &[],
            options,
        )
        .unwrap()
    }
    pub fn resolve(&self, chain: &[Vec<u8>], now: u64) -> Option<Zeroizing<Vec<u8>>> {
        (chain == self.chain.as_slice() && now == NOW).then(|| Zeroizing::new(self.public.to_vec()))
    }
    pub fn status(&self, token: &[u8]) -> Result<VerifiedTokenStatusList, TokenStatusListError> {
        verify_token_status_list_cwt_with_x5chain(
            token,
            CoseSignatureAlgorithm::Es256,
            |chain, now| self.resolve(chain, now),
            URI,
            NOW,
            TokenStatusListFreshnessPolicy::default(),
        )
    }
    pub fn identifiers(
        &self,
        token: &[u8],
    ) -> Result<VerifiedIdentifierList, TokenStatusListError> {
        verify_identifier_list_cwt_with_x5chain(
            token,
            CoseSignatureAlgorithm::Es256,
            |chain, now| self.resolve(chain, now),
            URI,
            NOW,
            TokenStatusListFreshnessPolicy::default(),
        )
    }
}
