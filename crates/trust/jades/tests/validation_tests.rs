// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

//! JAdES Baseline-B validation and adversarial-boundary tests.

use envelopes_x509::{parse_cert_der, X509Certificate, X509Chain, X509Policy};
use identity_revocation_core::{StatusCheckError, StatusChecker};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    x509::{
        extension::{BasicConstraints, KeyUsage},
        X509Builder, X509NameBuilder,
    },
};
use reallyme_codec::{
    base64::bytes_to_base64,
    base64url::{base64url_to_bytes, bytes_to_base64url},
};
use reallyme_trust_core::{
    CertificateStatusPolicy, DirectTrustEntry, SignatureVerifier, SignatureVerifyError,
    StatusRequirement, TrustConfig, TrustEvaluationContext, TrustOutcome, TrustPolicyId,
    TrustPurpose, TrustSourceEvidence,
};
use reallyme_trust_jades::{
    authenticate_compact_jades, validate_compact_jades, AuthenticatedCompactJws,
    CompactJwsVerificationError, CompactJwsVerificationErrorReason, CompactJwsVerifier,
    JadesAuthenticationInput, JadesErrorReason, JadesPolicy, JadesSignatureAlgorithm,
    JadesValidationInput, JadesVerificationKey,
};
use time::OffsetDateTime;
use zeroize::Zeroizing;

const SIGNING_TIME: i64 = 1_789_344_000;
const NOT_BEFORE: i64 = 1_767_225_600;
const NOT_AFTER: i64 = 1_893_456_000;

struct TestJwsVerifier {
    authenticated_header: Vec<u8>,
    failure: Option<CompactJwsVerificationErrorReason>,
}

impl CompactJwsVerifier for TestJwsVerifier {
    fn verify(
        &self,
        _compact: &str,
        algorithm: JadesSignatureAlgorithm,
        key: JadesVerificationKey<'_>,
    ) -> Result<AuthenticatedCompactJws, CompactJwsVerificationError> {
        if let Some(reason) = self.failure {
            return Err(CompactJwsVerificationError::new(reason));
        }
        assert_eq!(algorithm, JadesSignatureAlgorithm::Es256);
        assert!(matches!(key, JadesVerificationKey::P256Sec1(bytes) if !bytes.is_empty()));
        Ok(AuthenticatedCompactJws::new(
            Zeroizing::new(self.authenticated_header.clone()),
            Zeroizing::new(b"verified-payload".to_vec()),
        ))
    }
}

struct UnusedCertificateVerifier;

#[test]
fn authenticator_preserves_component_failure_reasons() {
    use reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::IdentityStackError;
    use reallyme_ssi_proto::upstream_failure::{
        JoseErrorReason, StackErrorSource, UpstreamFailure,
    };

    struct RejectingVerifier(CompactJwsVerificationError);
    impl CompactJwsVerifier for RejectingVerifier {
        fn verify(
            &self,
            _compact: &str,
            _algorithm: JadesSignatureAlgorithm,
            _key: JadesVerificationKey<'_>,
        ) -> Result<AuthenticatedCompactJws, CompactJwsVerificationError> {
            Err(self.0)
        }
    }

    let certificate = signing_certificate();
    let compact = compact(&x5c_with_thumbprint_header(&certificate));
    let policy = JadesPolicy::default();
    for (backend_reason, policy_reason) in [
        (
            CompactJwsVerificationErrorReason::InvalidInput,
            JadesErrorReason::InvalidSignature,
        ),
        (
            CompactJwsVerificationErrorReason::InvalidSignature,
            JadesErrorReason::InvalidSignature,
        ),
        (
            CompactJwsVerificationErrorReason::BackendFailure,
            JadesErrorReason::InvalidSignature,
        ),
        (
            CompactJwsVerificationErrorReason::UnsupportedAlgorithm,
            JadesErrorReason::UnsupportedSignatureAlgorithm,
        ),
    ] {
        let origin = UpstreamFailure::jose(
            JoseErrorReason::JOSE_ERROR_REASON_JWS_INVALID_SIGNATURE,
            JadesErrorReason::InvalidSignature.into(),
        );
        for upstream in [None, Some(origin)] {
            let backend = match upstream {
                Some(failure) => {
                    CompactJwsVerificationError::with_upstream(backend_reason, failure)
                }
                None => CompactJwsVerificationError::new(backend_reason),
            };
            let error = authenticate_compact_jades(
                JadesAuthenticationInput {
                    compact: &compact,
                    expected_signing_certificate: &certificate,
                    evaluation_time: OffsetDateTime::from_unix_timestamp(SIGNING_TIME).unwrap(),
                    policy: &policy,
                },
                &RejectingVerifier(backend),
            )
            .err()
            .expect("backend rejects authentication");
            assert_eq!(error.reason(), policy_reason);
            assert_eq!(
                error.upstream_failure(),
                upstream.map(|failure| failure.with_context(policy_reason.into()))
            );
            let forwarded: IdentityStackError = error.into();
            let expected: IdentityStackError = match upstream {
                Some(failure) => failure.into(),
                None => reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason::from(policy_reason).into(),
            };
            assert_eq!(forwarded, expected);
        }
    }
}

impl SignatureVerifier for UnusedCertificateVerifier {
    fn verify_chain(
        &self,
        _chain: &X509Chain,
        _now: OffsetDateTime,
    ) -> Result<(), SignatureVerifyError> {
        Err(SignatureVerifyError::BackendFailure)
    }
}

struct AllowAllStatus;

impl StatusChecker for AllowAllStatus {
    fn check(&self, _cert: &X509Certificate, _now_unix: u64) -> Result<(), StatusCheckError> {
        Ok(())
    }
}

#[test]
fn authenticates_proof_only_against_the_exact_expected_leaf() {
    let certificate = signing_certificate();
    let header = x5c_with_thumbprint_header(&certificate);
    let compact = compact(&header);
    let verifier = TestJwsVerifier {
        authenticated_header: header.as_bytes().to_vec(),
        failure: None,
    };
    let evaluation_time = OffsetDateTime::from_unix_timestamp(SIGNING_TIME).unwrap();
    let policy = JadesPolicy::default();
    let authenticated = authenticate_compact_jades(
        JadesAuthenticationInput {
            compact: &compact,
            expected_signing_certificate: &certificate,
            evaluation_time,
            policy: &policy,
        },
        &verifier,
    )
    .expect("the exact expected leaf should authenticate without path trust");
    assert_eq!(authenticated.payload(), b"verified-payload");
    assert_eq!(
        authenticated.encoded_signature_sha256(),
        reallyme_crypto::sha2::digest(b"AA").as_bytes(),
    );
    assert_eq!(authenticated.signing_certificate(), Some(&certificate));
    assert_eq!(
        authenticated.presented_certificates(),
        std::slice::from_ref(&certificate)
    );

    let wrong_certificate = signing_certificate();
    let error = authenticate_compact_jades(
        JadesAuthenticationInput {
            compact: &compact,
            expected_signing_certificate: &wrong_certificate,
            evaluation_time,
            policy: &policy,
        },
        &verifier,
    )
    .err()
    .expect("a substituted expected leaf must fail closed");
    assert_eq!(error.reason(), JadesErrorReason::SigningCertificateMismatch);
}

#[test]
fn validates_authenticated_header_thumbprint_time_and_direct_trust() {
    let certificate = signing_certificate();
    let thumbprint = bytes_to_base64url(reallyme_crypto::sha2::digest(&certificate.der).as_bytes());
    let header =
        format!("{{\"alg\":\"ES256\",\"iat\":{SIGNING_TIME},\"x5t#S256\":\"{thumbprint}\"}}");

    let validated = validate(
        &header,
        std::slice::from_ref(&certificate),
        enforced_status(),
    )
    .expect("valid JAdES input");

    assert_eq!(validated.payload(), b"verified-payload");
    assert_eq!(validated.signing_certificate().der, certificate.der);
    assert_eq!(validated.trust_decision().outcome(), TrustOutcome::Trusted);
    assert_eq!(
        validated.signature_algorithm(),
        JadesSignatureAlgorithm::Es256
    );
}

#[test]
fn extracts_exact_signer_and_protected_attributes_from_the_validated_signature() {
    use reallyme_codec_proto::{decode_protobuf, encode_protobuf};
    use reallyme_ssi_proto::generated::proto::identity::trust::{
        jades::v1::JadesSignedAttributes, x509::v1::CertificateExportResult,
    };

    let certificate = signing_certificate();
    let thumbprint = sha256_thumbprint(&certificate);
    // Include noncanonical JSON whitespace and ordering. The extraction
    // must release the representation covered by the signature.
    let header = format!(
        "{{ \"x5t#S256\" : \"{thumbprint}\", \"iat\" : {SIGNING_TIME}, \"alg\" : \"ES256\" }}"
    );
    let validated = validate(
        &header,
        std::slice::from_ref(&certificate),
        enforced_status(),
    )
    .unwrap();

    let signer = validated.extract_signer();
    let attributes = validated.extract_signed_attributes();
    assert_eq!(
        signer.certificate_der.as_slice(),
        certificate.der.as_slice()
    );
    assert_eq!(
        attributes.protected_header_json.as_slice(),
        header.as_bytes()
    );

    let encoded_signer = encode_protobuf(&signer).unwrap();
    let encoded_attributes = encode_protobuf(&attributes).unwrap();
    let decoded_signer: CertificateExportResult = decode_protobuf(&encoded_signer).unwrap();
    let decoded_attributes: JadesSignedAttributes = decode_protobuf(&encoded_attributes).unwrap();
    assert_eq!(decoded_signer, signer);
    assert_eq!(decoded_attributes, attributes);
}

#[test]
fn reparses_supplied_der_before_using_projected_certificate_fields() {
    let certificate = signing_certificate();
    let mut altered_projection = certificate.clone();
    altered_projection.profile.subject.rdns.clear();
    altered_projection.spki_der = vec![0_u8; 1];
    let thumbprint = bytes_to_base64url(reallyme_crypto::sha2::digest(&certificate.der).as_bytes());
    let header =
        format!("{{\"alg\":\"ES256\",\"iat\":{SIGNING_TIME},\"x5t#S256\":\"{thumbprint}\"}}");
    let compact = compact(&header);
    let config = trust_config(certificate.clone(), enforced_status());
    let verifier = TestJwsVerifier {
        authenticated_header: header.as_bytes().to_vec(),
        failure: None,
    };

    let validated = validate_compact_jades(
        JadesValidationInput {
            compact: &compact,
            presented_certificates: std::slice::from_ref(&altered_projection),
            trust_config: &config,
            policy: &JadesPolicy::default(),
        },
        &verifier,
        &UnusedCertificateVerifier,
        Some(&AllowAllStatus),
    )
    .expect("DER-derived projection must be accepted");

    assert_eq!(validated.signing_certificate(), &certificate);
}

#[test]
fn validates_canonical_x5c_as_the_presented_chain() {
    let certificate = signing_certificate();
    let header = x5c_with_thumbprint_header(&certificate);

    let validated = validate(
        &header,
        std::slice::from_ref(&certificate),
        enforced_status(),
    )
    .expect("valid embedded certificate");
    assert_eq!(validated.signing_certificate().der, certificate.der);
}

#[test]
fn rejects_missing_or_mismatched_signing_certificate_references() {
    let certificate = signing_certificate();
    let missing = format!("{{\"alg\":\"ES256\",\"iat\":{SIGNING_TIME}}}");
    assert_reason(
        &missing,
        std::slice::from_ref(&certificate),
        enforced_status(),
        JadesErrorReason::MissingSigningCertificateReference,
    );

    let mismatch = format!(
        "{{\"alg\":\"ES256\",\"iat\":{SIGNING_TIME},\"x5t#S256\":\"{}\"}}",
        bytes_to_base64url(&[7_u8; 32])
    );
    assert_reason(
        &mismatch,
        std::slice::from_ref(&certificate),
        enforced_status(),
        JadesErrorReason::SigningCertificateMismatch,
    );
}

#[test]
fn accepts_x5c_as_the_signing_certificate_reference() {
    let certificate = signing_certificate();
    let header = format!(
        "{{\"alg\":\"ES256\",\"iat\":{SIGNING_TIME},\"x5c\":[\"{}\"]}}",
        bytes_to_base64(&certificate.der)
    );
    let validated = validate(
        &header,
        std::slice::from_ref(&certificate),
        enforced_status(),
    )
    .expect("a protected x5c chain identifies the signing certificate");
    assert_eq!(validated.signing_certificate().der, certificate.der);

    let compact = compact(&header);
    let verifier = TestJwsVerifier {
        authenticated_header: header.as_bytes().to_vec(),
        failure: None,
    };
    let authenticated = authenticate_compact_jades(
        JadesAuthenticationInput {
            compact: &compact,
            expected_signing_certificate: &certificate,
            evaluation_time: OffsetDateTime::from_unix_timestamp(SIGNING_TIME).unwrap(),
            policy: &JadesPolicy::default(),
        },
        &verifier,
    )
    .expect("an authenticated x5c chain identifies the signing certificate");
    assert_eq!(authenticated.payload(), b"verified-payload");
}

#[test]
fn rejects_prohibited_sha1_x5t_parameter() {
    let certificate = signing_certificate();
    let header = format!(
        "{{\"alg\":\"ES256\",\"iat\":{SIGNING_TIME},\"x5t\":\"prohibited\",\"x5c\":[\"{}\"],\"x5t#S256\":\"{}\"}}",
        bytes_to_base64(&certificate.der),
        sha256_thumbprint(&certificate)
    );
    assert_reason(
        &header,
        std::slice::from_ref(&certificate),
        enforced_status(),
        JadesErrorReason::InvalidProtectedHeader,
    );
}

#[test]
fn rejects_ambiguous_and_post_transition_legacy_signing_times() {
    let certificate = signing_certificate();
    let thumbprint = bytes_to_base64url(reallyme_crypto::sha2::digest(&certificate.der).as_bytes());
    let ambiguous = format!(
        "{{\"alg\":\"ES256\",\"iat\":{SIGNING_TIME},\"sigT\":\"2024-01-01T00:00:00Z\",\"x5t#S256\":\"{thumbprint}\"}}"
    );
    assert_reason(
        &ambiguous,
        std::slice::from_ref(&certificate),
        enforced_status(),
        JadesErrorReason::InvalidClaimedSigningTime,
    );

    let post_transition = format!(
        "{{\"alg\":\"ES256\",\"sigT\":\"2026-09-14T00:00:00Z\",\"x5t#S256\":\"{thumbprint}\"}}"
    );
    assert_reason(
        &post_transition,
        std::slice::from_ref(&certificate),
        enforced_status(),
        JadesErrorReason::SigningTimeOutsidePolicy,
    );
}

#[test]
fn rejects_sha256_in_x5t_o_and_short_sig_x5ts() {
    let certificate = signing_certificate();
    let digest = bytes_to_base64url(reallyme_crypto::sha2::digest(&certificate.der).as_bytes());
    let x5t_o = format!(
        "{{\"alg\":\"ES256\",\"iat\":{SIGNING_TIME},\"x5t#o\":{{\"digAlg\":\"sha-256\",\"digVal\":\"{digest}\"}}}}"
    );
    assert_reason(
        &x5t_o,
        std::slice::from_ref(&certificate),
        enforced_status(),
        JadesErrorReason::InvalidCertificateReference,
    );

    let sig_x5ts = format!(
        "{{\"alg\":\"ES256\",\"iat\":{SIGNING_TIME},\"sigX5ts\":[{{\"digAlg\":\"sha-256\",\"digVal\":\"{digest}\"}}]}}"
    );
    assert_reason(
        &sig_x5ts,
        std::slice::from_ref(&certificate),
        enforced_status(),
        JadesErrorReason::InvalidCertificateReference,
    );
}

#[test]
fn accepts_sig_x5ts_for_a_unique_subset_of_the_certification_path() {
    let signer = signing_certificate();
    let referenced_path_certificate = signing_certificate();
    let unreferenced_path_certificate = signing_certificate();
    let signer_digest = bytes_to_base64url(reallyme_crypto::sha2::digest(&signer.der).as_bytes());
    let path_digest = bytes_to_base64url(
        reallyme_crypto::sha2::digest(&referenced_path_certificate.der).as_bytes(),
    );
    let header = format!(
        "{{\"alg\":\"ES256\",\"iat\":{SIGNING_TIME},\"sigX5ts\":[{{\"digAlg\":\"sha-256\",\"digVal\":\"{signer_digest}\"}},{{\"digAlg\":\"sha-256\",\"digVal\":\"{path_digest}\"}}]}}"
    );
    let path = [
        signer,
        referenced_path_certificate,
        unreferenced_path_certificate,
    ];

    validate(&header, &path, enforced_status())
        .expect("direct trust may accept the signer while sigX5ts references a path subset");
}

#[test]
fn rejects_a_backend_receipt_for_different_header_bytes() {
    let certificate = signing_certificate();
    let thumbprint = bytes_to_base64url(reallyme_crypto::sha2::digest(&certificate.der).as_bytes());
    let header =
        format!("{{\"alg\":\"ES256\",\"iat\":{SIGNING_TIME},\"x5t#S256\":\"{thumbprint}\"}}");
    let compact = compact(&header);
    let config = trust_config(certificate.clone(), enforced_status());
    let verifier = TestJwsVerifier {
        authenticated_header: b"{\"alg\":\"ES256\"}".to_vec(),
        failure: None,
    };
    let error = validate_compact_jades(
        JadesValidationInput {
            compact: &compact,
            presented_certificates: std::slice::from_ref(&certificate),
            trust_config: &config,
            policy: &JadesPolicy::default(),
        },
        &verifier,
        &UnusedCertificateVerifier,
        None,
    )
    .err()
    .expect("altered receipt must fail");
    assert_eq!(error.reason(), JadesErrorReason::InvalidSignature);
}

#[test]
fn rejects_a_backend_receipt_for_different_payload_bytes() {
    let certificate = signing_certificate();
    let thumbprint = bytes_to_base64url(reallyme_crypto::sha2::digest(&certificate.der).as_bytes());
    let header =
        format!("{{\"alg\":\"ES256\",\"iat\":{SIGNING_TIME},\"x5t#S256\":\"{thumbprint}\"}}");
    let compact = format!(
        "{}.{}.AA",
        bytes_to_base64url(header.as_bytes()),
        bytes_to_base64url(b"different-payload")
    );
    let config = trust_config(certificate.clone(), enforced_status());
    let verifier = TestJwsVerifier {
        authenticated_header: header.as_bytes().to_vec(),
        failure: None,
    };
    let error = validate_compact_jades(
        JadesValidationInput {
            compact: &compact,
            presented_certificates: std::slice::from_ref(&certificate),
            trust_config: &config,
            policy: &JadesPolicy::default(),
        },
        &verifier,
        &UnusedCertificateVerifier,
        None,
    )
    .err()
    .expect("altered payload receipt must fail");
    assert_eq!(error.reason(), JadesErrorReason::InvalidSignature);
}

#[test]
fn preserves_indeterminate_status_as_a_distinct_failure() {
    let certificate = signing_certificate();
    let thumbprint = bytes_to_base64url(reallyme_crypto::sha2::digest(&certificate.der).as_bytes());
    let header =
        format!("{{\"alg\":\"ES256\",\"iat\":{SIGNING_TIME},\"x5t#S256\":\"{thumbprint}\"}}");
    let error = validate_with_status_checker(
        &header,
        std::slice::from_ref(&certificate),
        required_status(),
        None,
    )
    .err()
    .expect("required status without a checker must remain indeterminate");
    assert_eq!(
        error.reason(),
        JadesErrorReason::CertificatePathIndeterminate
    );
}

#[test]
fn maps_every_public_reason_to_a_canonical_protobuf_enum() {
    use reallyme_ssi_proto::generated::proto::reallyme::identity_core::v1::IdentityCoreErrorReason;

    let mapped = IdentityCoreErrorReason::from(JadesErrorReason::SigningCertificateMismatch);
    assert_eq!(
        mapped,
        IdentityCoreErrorReason::IDENTITY_CORE_ERROR_REASON_JADES_SIGNING_CERTIFICATE_MISMATCH
    );
}

fn validate(
    header: &str,
    certificates: &[X509Certificate],
    status_policy: CertificateStatusPolicy,
) -> Result<reallyme_trust_jades::ValidatedJades, reallyme_trust_jades::JadesError> {
    validate_with_status_checker(header, certificates, status_policy, Some(&AllowAllStatus))
}

fn validate_with_status_checker(
    header: &str,
    certificates: &[X509Certificate],
    status_policy: CertificateStatusPolicy,
    status_checker: Option<&dyn StatusChecker>,
) -> Result<reallyme_trust_jades::ValidatedJades, reallyme_trust_jades::JadesError> {
    let certificate = certificates
        .first()
        .cloned()
        .unwrap_or_else(signing_certificate);
    let compact = compact(header);
    let decoded_header = compact
        .split('.')
        .next()
        .and_then(|value| base64url_to_bytes(value).ok())
        .expect("test header");
    let config = trust_config(certificate, status_policy);
    let verifier = TestJwsVerifier {
        authenticated_header: decoded_header,
        failure: None,
    };
    validate_compact_jades(
        JadesValidationInput {
            compact: &compact,
            presented_certificates: certificates,
            trust_config: &config,
            policy: &JadesPolicy::default(),
        },
        &verifier,
        &UnusedCertificateVerifier,
        status_checker,
    )
}

fn assert_reason(
    header: &str,
    certificates: &[X509Certificate],
    status_policy: CertificateStatusPolicy,
    expected: JadesErrorReason,
) {
    let error = validate(header, certificates, status_policy)
        .err()
        .expect("input must fail");
    assert_eq!(error.reason(), expected);
}

fn sha256_thumbprint(certificate: &X509Certificate) -> String {
    bytes_to_base64url(reallyme_crypto::sha2::digest(&certificate.der).as_bytes())
}

fn x5c_with_thumbprint_header(certificate: &X509Certificate) -> String {
    format!(
        "{{\"alg\":\"ES256\",\"iat\":{SIGNING_TIME},\"x5c\":[\"{}\"],\"x5t#S256\":\"{}\"}}",
        bytes_to_base64(&certificate.der),
        sha256_thumbprint(certificate)
    )
}

fn compact(header: &str) -> String {
    format!(
        "{}.{}.AA",
        bytes_to_base64url(header.as_bytes()),
        bytes_to_base64url(b"verified-payload")
    )
}

fn enforced_status() -> CertificateStatusPolicy {
    CertificateStatusPolicy {
        leaf: StatusRequirement::Required,
        intermediates: StatusRequirement::Required,
        trust_anchor: StatusRequirement::Exempt,
    }
}

fn required_status() -> CertificateStatusPolicy {
    CertificateStatusPolicy {
        leaf: StatusRequirement::Required,
        intermediates: StatusRequirement::Required,
        trust_anchor: StatusRequirement::Exempt,
    }
}

fn trust_config(
    certificate: X509Certificate,
    status_policy: CertificateStatusPolicy,
) -> TrustConfig {
    let source = TrustSourceEvidence {
        source_id: [11_u8; 32],
        snapshot_id: [12_u8; 32],
    };
    TrustConfig {
        trust_roots: Vec::new(),
        now: OffsetDateTime::from_unix_timestamp(SIGNING_TIME).unwrap(),
        policy: X509Policy {
            require_leaf_digital_signature: true,
            ..X509Policy::default()
        },
        link_policy: Default::default(),
        evaluation: TrustEvaluationContext {
            purpose: TrustPurpose::JadesSigner,
            policy_id: TrustPolicyId::EtsiJadesBaselineBV1,
            status_policy,
            source: Some(source),
        },
        direct_trust: vec![DirectTrustEntry {
            certificate,
            purpose: TrustPurpose::JadesSigner,
            policy_id: TrustPolicyId::EtsiJadesBaselineBV1,
            source,
        }],
    }
}

fn signing_certificate() -> X509Certificate {
    let key = p256_key();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
    builder.set_serial_number(&serial).unwrap();

    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COUNTRYNAME, "MT").unwrap();
    name.append_entry_by_nid(Nid::ORGANIZATIONNAME, "ReallyMe Test Operator")
        .unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "JAdES Signer")
        .unwrap();
    let name = name.build();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::from_unix(NOT_BEFORE).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::from_unix(NOT_AFTER).unwrap())
        .unwrap();
    builder
        .append_extension(BasicConstraints::new().critical().build().unwrap())
        .unwrap();
    builder
        .append_extension(
            KeyUsage::new()
                .critical()
                .digital_signature()
                .build()
                .unwrap(),
        )
        .unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();

    parse_cert_der(&builder.build().to_der().unwrap()).unwrap()
}

fn p256_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = EcKey::generate(&group).unwrap();
    PKey::from_ec_key(key).unwrap()
}
