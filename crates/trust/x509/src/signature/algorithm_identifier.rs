// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use asn1_rs::{Any, Class, FromDer, Oid, Tag};
use oid_registry::{OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_NIST_EC_P384, OID_NIST_EC_P521};
use reallyme_crypto::ecdsa_explicit::EcdsaCurve;

use super::ecdsa_hash;
use crate::{X509Error, X509SignatureFailure};

/// Context-specific tag number of the explicit TBSCertificate `version` field.
const TBS_VERSION_TAG: Tag = Tag(0);
const P256_SEC1_BYTES: (usize, usize) = (33, 65);
const P384_SEC1_BYTES: (usize, usize) = (49, 97);
const P521_SEC1_BYTES: (usize, usize) = (67, 133);

/// Enforce RFC 5280 Section 4.1.1.2: the `signature` field inside
/// TBSCertificate must contain the same algorithm identifier as the outer
/// `signatureAlgorithm` field.
///
/// The comparison is over the exact DER encodings of both AlgorithmIdentifier
/// values, parameters included, so an issuer-signed identifier cannot differ
/// from the identifier the verifier dispatches on.
pub(super) fn validate_signature_algorithm_identifiers(
    certificate_der: &[u8],
    signature_oid: &Oid<'_>,
) -> Result<(), X509Error> {
    let (tbs_identifier, outer_identifier) = signature_algorithm_identifiers(certificate_der)
        .ok_or(X509Error::SignatureFailed(
            X509SignatureFailure::BackendFailure,
        ))?;
    if tbs_identifier != outer_identifier {
        return Err(X509Error::SignatureFailed(
            X509SignatureFailure::AlgorithmIdentifierMismatch,
        ));
    }
    if ecdsa_hash(signature_oid).is_some() {
        let (_, parameters) = algorithm_fields(outer_identifier).ok_or(
            X509Error::SignatureFailed(X509SignatureFailure::UnsupportedAlgorithm),
        )?;
        // RFC 5758 omits the parameters field entirely. Check the received
        // sequence so neither NULL nor extra elements can be ignored.
        if !parameters.is_empty() {
            return Err(X509Error::SignatureFailed(
                X509SignatureFailure::UnsupportedAlgorithm,
            ));
        }
    }
    Ok(())
}

/// Require RFC 5480 id-ecPublicKey with exactly one named-curve parameter.
pub(super) fn require_named_ec_key(spki_der: &[u8]) -> Result<EcdsaCurve, X509Error> {
    let unsupported = X509Error::SignatureFailed(X509SignatureFailure::UnsupportedAlgorithm);
    let spki = sequence_contents(spki_der).ok_or(unsupported)?;
    let (identifier, key) = next_element(spki).ok_or(unsupported)?;
    let (remaining, key) = Any::from_der(key).map_err(|_| unsupported)?;
    if !remaining.is_empty()
        || key.header.class() != Class::Universal
        || key.header.tag() != Tag::BitString
        || key.header.is_constructed()
    {
        return Err(unsupported);
    }
    let (algorithm, parameters) = algorithm_fields(identifier).ok_or(unsupported)?;
    let (curve_oid, remaining) = read_oid(parameters).ok_or(unsupported)?;
    if algorithm != OID_KEY_TYPE_EC_PUBLIC_KEY || !remaining.is_empty() {
        return Err(unsupported);
    }
    let (curve, lengths) = if curve_oid == OID_EC_P256 {
        (EcdsaCurve::P256, P256_SEC1_BYTES)
    } else if curve_oid == OID_NIST_EC_P384 {
        (EcdsaCurve::P384, P384_SEC1_BYTES)
    } else if curve_oid == OID_NIST_EC_P521 {
        (EcdsaCurve::P521, P521_SEC1_BYTES)
    } else {
        return Err(unsupported);
    };
    // A supported named-curve declaration must describe a supported SEC1
    // representation of that curve. Mathematical point checks remain Crypto's
    // responsibility; the signature hash never determines this declaration.
    let (_, sec1) = key.data.split_first().ok_or(unsupported)?;
    let encoded_length = match sec1.first() {
        Some(2 | 3) => lengths.0,
        Some(4) => lengths.1,
        _ => return Err(unsupported),
    };
    if sec1.len() != encoded_length {
        return Err(unsupported);
    }
    Ok(curve)
}

fn algorithm_fields(der: &[u8]) -> Option<(Oid<'_>, &[u8])> {
    read_oid(sequence_contents(der)?)
}

fn sequence_contents(der: &[u8]) -> Option<&[u8]> {
    let (remaining, any) = Any::from_der(der).ok()?;
    (remaining.is_empty()
        && any.header.class() == Class::Universal
        && any.header.tag() == Tag::Sequence
        && any.header.is_constructed())
    .then_some(any.data)
}

fn read_oid(der: &[u8]) -> Option<(Oid<'_>, &[u8])> {
    let (remaining, any) = Any::from_der(der).ok()?;
    if any.header.class() != Class::Universal
        || any.header.tag() != Tag::Oid
        || any.header.is_constructed()
    {
        return None;
    }
    Some((Oid::try_from(any).ok()?, remaining))
}

/// Return the raw DER of `(tbsCertificate.signature, signatureAlgorithm)`.
fn signature_algorithm_identifiers(certificate_der: &[u8]) -> Option<(&[u8], &[u8])> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (tbs_der, after_tbs) = next_element(sequence_contents(certificate_der)?)?;
    let (outer_identifier, _) = next_element(after_tbs)?;

    // TBSCertificate ::= SEQUENCE { [0] EXPLICIT version OPTIONAL,
    //                               serialNumber, signature, ... }
    let (first, after_first) = next_element(sequence_contents(tbs_der)?)?;
    let after_serial = if is_explicit_version(first)? {
        let (_serial, after_serial) = next_element(after_first)?;
        after_serial
    } else {
        after_first
    };
    let (tbs_identifier, _) = next_element(after_serial)?;

    Some((tbs_identifier, outer_identifier))
}

/// Split one complete DER element from the front of `input`.
fn next_element(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (remaining, _) = Any::from_der(input).ok()?;
    let consumed = input.len().checked_sub(remaining.len())?;
    let element = input.get(..consumed)?;
    if element.is_empty() {
        return None;
    }
    Some((element, remaining))
}

fn is_explicit_version(element: &[u8]) -> Option<bool> {
    let (_, value) = Any::from_der(element).ok()?;
    Some(value.header.class() == Class::ContextSpecific && value.header.tag() == TBS_VERSION_TAG)
}
