// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use const_oid::db::{
    rfc5912::{ID_SHA_1, ID_SHA_256},
    rfc6960::ID_PKIX_OCSP_NONCE,
};
use der::asn1::{Null, ObjectIdentifier, OctetStringRef, UintRef};
use der::{Encode, Sequence};
use openssl::hash::{hash, MessageDigest};
use openssl::x509::X509;
use reallyme_ssi_proto::generated::proto::identity::trust::revocation::v1::{
    EncodedOcspRequest, OcspCertIdHash,
};
use reallyme_trust_x509::{parse_cert_der, X509Certificate};
use zeroize::Zeroizing;

use super::issuer_key_identifier::subject_public_key_bits;
use crate::ocsp::{OcspRequestError, OcspRequestErrorReason as Reason, OCSP_REQUEST_NONCE_BYTES};

// One CertID and one optional 32-octet nonce, including their DER headers.
const MAX_OCSP_REQUEST_BYTES: usize = 256;
const NONCE_DER_BYTES: usize = OCSP_REQUEST_NONCE_BYTES + 2;

#[derive(Sequence)]
struct HashIdentifier {
    algorithm: ObjectIdentifier,
    parameters: Null,
}

#[derive(Sequence)]
struct CertificateIdentifier<'a> {
    hash: HashIdentifier,
    issuer_name_hash: &'a OctetStringRef,
    issuer_key_hash: &'a OctetStringRef,
    certificate_serial: UintRef<'a>,
}

#[derive(Sequence)]
struct SingleRequest<'a> {
    certificate: CertificateIdentifier<'a>,
}

#[derive(Sequence)]
struct NonceExtension<'a> {
    oid: ObjectIdentifier,
    // The default critical flag is false. The value contains the DER Nonce.
    value: &'a OctetStringRef,
}

#[derive(Sequence)]
struct UnsignedRequestData<'a> {
    // Version v1 is the DER default and no requestor name is needed.
    requests: Vec<SingleRequest<'a>>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT", optional = "true")]
    extensions: Option<Vec<NonceExtension<'a>>>,
}

#[derive(Sequence)]
struct UnsignedRequest<'a> {
    data: UnsignedRequestData<'a>,
}

pub(in crate::ocsp) fn encode_request(
    certificate_der: &[u8],
    issuer_der: &[u8],
    algorithm: OcspCertIdHash,
    nonce: Option<&[u8]>,
) -> Result<EncodedOcspRequest, OcspRequestError> {
    let certificate = parse_cert_der(certificate_der).map_err(|_| Reason::InvalidCertificate)?;
    let issuer = parse_cert_der(issuer_der).map_err(|_| Reason::InvalidCertificate)?;
    verify_issuer_binding(&certificate, &issuer)?;

    let (oid, digest) = match algorithm {
        OcspCertIdHash::Sha256 => (ID_SHA_256, MessageDigest::sha256()),
        OcspCertIdHash::Sha1 => (ID_SHA_1, MessageDigest::sha1()),
        _ => return Err(Reason::UnsupportedCertIdHash.into()),
    };
    // RFC 6960 hashes the exact Name in the certificate being checked and
    // the issuer's BIT STRING value without DER framing or padding metadata.
    let key_bits =
        subject_public_key_bits(&issuer.spki_der).map_err(|_| Reason::InvalidCertificate)?;
    let issuer_name = hash(digest, &certificate.issuer_der).map_err(|_| Reason::Encoding)?;
    let issuer_key = hash(digest, key_bits).map_err(|_| Reason::Encoding)?;
    let identifier = CertificateIdentifier {
        hash: HashIdentifier {
            algorithm: oid,
            parameters: Null,
        },
        issuer_name_hash: OctetStringRef::new(issuer_name.as_ref())
            .map_err(|_| Reason::Encoding)?,
        issuer_key_hash: OctetStringRef::new(issuer_key.as_ref()).map_err(|_| Reason::Encoding)?,
        certificate_serial: UintRef::new(&certificate.serial).map_err(|_| Reason::Encoding)?,
    };

    let mut nonce_der = Zeroizing::new([0; NONCE_DER_BYTES]);
    let extensions = if let Some(nonce) = nonce {
        let encoded = OctetStringRef::new(nonce)
            .and_then(|value| value.encode_to_slice(nonce_der.as_mut()))
            .map_err(|_| Reason::Encoding)?;
        Some(vec![NonceExtension {
            oid: ID_PKIX_OCSP_NONCE,
            value: OctetStringRef::new(encoded).map_err(|_| Reason::Encoding)?,
        }])
    } else {
        None
    };
    let mut buffer = Zeroizing::new([0; MAX_OCSP_REQUEST_BYTES]);
    let encoded = UnsignedRequest {
        data: UnsignedRequestData {
            requests: vec![SingleRequest {
                certificate: identifier,
            }],
            extensions,
        },
    }
    .encode_to_slice(buffer.as_mut())
    .map_err(|_| Reason::Encoding)?;
    Ok(EncodedOcspRequest::default().with_request_der(encoded.to_vec()))
}

fn verify_issuer_binding(
    certificate: &X509Certificate,
    issuer: &X509Certificate,
) -> Result<(), Reason> {
    if certificate.issuer_der != issuer.subject_der
        || certificate
            .authority_key_identifier
            .as_deref()
            .is_some_and(|identifier| !issuer.matches_key_identifier(identifier))
    {
        return Err(Reason::IssuerMismatch);
    }
    // Name and AKI comparisons alone cannot distinguish an issuing key from
    // a replacement key presented under the same issuer identity.
    let leaf = X509::from_der(&certificate.der).map_err(|_| Reason::InvalidCertificate)?;
    let issuer = X509::from_der(&issuer.der).map_err(|_| Reason::InvalidCertificate)?;
    let key = issuer
        .public_key()
        .map_err(|_| Reason::InvalidCertificate)?;
    if !leaf.verify(&key).map_err(|_| Reason::IssuerMismatch)? {
        return Err(Reason::IssuerMismatch);
    }
    Ok(())
}
