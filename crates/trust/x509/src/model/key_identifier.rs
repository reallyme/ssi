// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_crypto::key_identifier::subject_key_identifier_sha1;
use reallyme_crypto::sha2::{digest, digest_sha2_384, digest_sha2_512};
use x509_parser::{prelude::FromDer, x509::SubjectPublicKeyInfo};

use super::{X509Certificate, MAX_X509_CERTIFICATE_DER_BYTES};

/// Length of every key identifier computed by the supported methods.
///
/// RFC 5280 Section 4.2.1.2 method 1 uses the full 160-bit SHA-1 value and
/// RFC 7093 Section 2 methods 1-3 truncate the SHA-2 value to its leftmost
/// 160 bits.
const COMPUTED_KEY_IDENTIFIER_BYTES: usize = 20;
const RFC5280_METHOD_TWO_KEY_IDENTIFIER_BYTES: usize = 8;

include!("generated/key_identifier_methods_api.rs");

include!("generated/key_identifier_providers_api.rs");

impl X509Certificate {
    #[must_use]
    fn rfc5280_method_one_key_identifier_impl(
        &self,
    ) -> Option<[u8; COMPUTED_KEY_IDENTIFIER_BYTES]> {
        computed_key_identifiers_for_spki(&self.spki_der).map(|[primary, ..]| primary)
    }

    #[must_use]
    fn rfc5280_method_two_key_identifier_impl(
        &self,
    ) -> Option<[u8; RFC5280_METHOD_TWO_KEY_IDENTIFIER_BYTES]> {
        self.rfc5280_method_one_key_identifier()
            .map(|method_one| method_two_from_method_one(&method_one))
    }

    fn matches_key_identifier_impl(&self, key_identifier: &[u8]) -> bool {
        let Some(computed) = computed_key_identifiers_for_spki(&self.spki_der) else {
            return false;
        };
        match key_identifier.len() {
            RFC5280_METHOD_TWO_KEY_IDENTIFIER_BYTES => {
                let [primary, ..] = computed;
                method_two_from_method_one(&primary).as_slice() == key_identifier
            }
            COMPUTED_KEY_IDENTIFIER_BYTES => computed
                .iter()
                .any(|identifier| identifier.as_slice() == key_identifier),
            _ => false,
        }
    }
}

fn method_two_from_method_one(
    method_one: &[u8; COMPUTED_KEY_IDENTIFIER_BYTES],
) -> [u8; RFC5280_METHOD_TWO_KEY_IDENTIFIER_BYTES] {
    let [.., first, b, c, d, e, f, g, h] = *method_one;
    [(first & 0x0f) | 0x40, b, c, d, e, f, g, h]
}

fn computed_key_identifiers_for_spki(
    spki_der: &[u8],
) -> Option<[[u8; COMPUTED_KEY_IDENTIFIER_BYTES]; 4]> {
    if spki_der.is_empty() || spki_der.len() > MAX_X509_CERTIFICATE_DER_BYTES {
        return None;
    }
    let (remaining, spki) = SubjectPublicKeyInfo::from_der(spki_der).ok()?;
    if !remaining.is_empty() || spki.subject_public_key.unused_bits != 0 {
        return None;
    }
    let public_key_bits: &[u8] = spki.subject_public_key.data.as_ref();
    if public_key_bits.is_empty() {
        return None;
    }
    computed_key_identifiers(public_key_bits)
}

fn computed_key_identifiers(
    public_key_bits: &[u8],
) -> Option<[[u8; COMPUTED_KEY_IDENTIFIER_BYTES]; 4]> {
    let sha1 = subject_key_identifier_sha1(public_key_bits).ok()?;
    Some([
        *sha1.as_bytes(),
        leftmost_160_bits(digest(public_key_bits).as_bytes()),
        leftmost_160_bits(digest_sha2_384(public_key_bits).as_bytes()),
        leftmost_160_bits(digest_sha2_512(public_key_bits).as_bytes()),
    ])
}

fn leftmost_160_bits(value: &[u8]) -> [u8; COMPUTED_KEY_IDENTIFIER_BYTES] {
    let mut identifier = [0_u8; COMPUTED_KEY_IDENTIFIER_BYTES];
    for (target, source) in identifier.iter_mut().zip(value) {
        *target = *source;
    }
    identifier
}
