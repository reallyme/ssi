// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(missing_docs, clippy::expect_used, clippy::indexing_slicing)]

#[cfg(test)]
mod tests {
    use reallyme_mdoc::{
        decode_mdoc_device_response_cbor, decode_mdoc_issuer_signed_cbor,
        encode_mdoc_device_response_cbor, encode_mdoc_issuer_signed_cbor, MdocDeviceDocument,
        MdocDeviceResponse, MdocDeviceSigned,
    };

    // These are transport probes with synthetic signatures, not verification fixtures.
    fn check_header(protected: &[u8]) {
        let mut auth = vec![
            0x84,
            0x40u8
                .checked_add(u8::try_from(protected.len()).expect("fixture size"))
                .expect("fixture size"),
        ];
        auth.extend_from_slice(protected);
        auth.extend_from_slice(&[0xa0, 0x41, 0xa0, 0x58, 0x40]);
        auth.extend_from_slice(&[0u8; 64]);
        let mut input = b"\xa1\x6aissuerAuth".to_vec();
        input.extend_from_slice(&auth);
        let document =
            decode_mdoc_issuer_signed_cbor(&input, "example.mdoc").expect("decode issuer");
        assert_eq!(document.issuer_signed.issuer_auth, auth);
        assert_eq!(
            encode_mdoc_issuer_signed_cbor(&document).expect("encode issuer"),
            input
        );
        let response = MdocDeviceResponse {
            version: "1.0".into(),
            status: 0,
            documents: vec![MdocDeviceDocument {
                doc_type: "example.mdoc".into(),
                issuer_signed: document,
                device_signed: MdocDeviceSigned {
                    name_spaces_cbor: vec![0xa0],
                    device_auth: vec![0x84, 0x40, 0xa0, 0xf6, 0x40],
                },
            }],
        };
        let encoded = encode_mdoc_device_response_cbor(&response).expect("encode response");
        let decoded = decode_mdoc_device_response_cbor(&encoded).expect("decode response");
        assert_eq!(
            decoded.documents[0].issuer_signed.issuer_signed.issuer_auth,
            auth
        );
        assert_eq!(
            encode_mdoc_device_response_cbor(&decoded).expect("reencode response"),
            encoded
        );
    }
    #[test]
    fn algorithm_only() {
        check_header(&[0xa1, 0x01, 0x26]);
    }
    #[test]
    fn algorithm_then_kid() {
        check_header(&[0xa2, 0x01, 0x26, 0x04, 0x42, 0x01, 0x02]);
    }
    #[test]
    fn kid_then_algorithm() {
        check_header(&[0xa2, 0x04, 0x42, 0x01, 0x02, 0x01, 0x26]);
    }
    #[test]
    fn additional_protected_field() {
        check_header(&[0xa2, 0x01, 0x26, 0x10, 0x63, 0x6d, 0x73, 0x6f]);
    }
}
