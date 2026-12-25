// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_trust_x509::{
    eudi_policy, parse_cert_der, screen_chain_policy_only_no_path_validation,
    EudiCertificateProfile, NameAttributeKind, NameAttributeValue, TrustAnchorRequirement,
    X509Chain,
};
use time::OffsetDateTime;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{ArtifactDigest, BoundedText, RegistrationError, RegistrationErrorReason};

include!("generated/wrpac_models_api.rs");

include!("generated/wrpac_methods_api.rs");

impl AccessCertificateBinding {
    fn try_new_impl(
        expected_leaf_digest: ArtifactDigest,
        holder_relying_party_id: &str,
        holder_service_id: &str,
        intermediary_association_id: Option<&str>,
        national_register_reference_digest: ArtifactDigest,
    ) -> Result<Self, RegistrationError> {
        Ok(Self {
            expected_leaf_digest,
            holder_relying_party_id: BoundedText::try_new(holder_relying_party_id)?,
            holder_service_id: BoundedText::try_new(holder_service_id)?,
            intermediary_association_id: intermediary_association_id
                .map(BoundedText::try_new)
                .transpose()?,
            national_register_reference_digest,
        })
    }
}

impl AuthenticatedAccessCertificateAssociation {
    const fn leaf_certificate_digest_impl(&self) -> ArtifactDigest {
        self.leaf_certificate_digest
    }

    fn holder_relying_party_id_impl(&self) -> &str {
        self.binding.holder_relying_party_id.expose()
    }

    fn holder_service_id_impl(&self) -> &str {
        self.binding.holder_service_id.expose()
    }

    fn intermediary_association_id_impl(&self) -> Option<&str> {
        self.binding
            .intermediary_association_id
            .as_ref()
            .map(BoundedText::expose)
    }

    const fn national_register_reference_digest_impl(&self) -> ArtifactDigest {
        self.binding.national_register_reference_digest
    }

    const fn valid_from_unix_seconds_impl(&self) -> i64 {
        self.valid_from_unix_seconds
    }

    const fn valid_until_unix_seconds_impl(&self) -> i64 {
        self.valid_until_unix_seconds
    }
}

include!("generated/wrpac_operations_api.rs");

fn authenticate_access_certificate_association_impl(
    leaf_der: &[u8],
    evaluation_time: OffsetDateTime,
    binding: AccessCertificateBinding,
) -> Result<AuthenticatedAccessCertificateAssociation, RegistrationError> {
    let leaf_digest = ArtifactDigest::of(leaf_der);
    if leaf_digest != binding.expected_leaf_digest {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::AuthenticationReceiptMismatch,
        ));
    }
    let certificate = parse_cert_der(leaf_der).map_err(|_error| {
        RegistrationError::from_reason(RegistrationErrorReason::InvalidCertificate)
    })?;
    let organization_identifier =
        exactly_one_subject_text(&certificate, NameAttributeKind::OrganizationIdentifier)?;
    if organization_identifier != binding.holder_relying_party_id.expose() {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::SemanticBindingMismatch,
        ));
    }
    let valid_from = certificate.not_before.unix_timestamp();
    let valid_until = certificate.not_after.unix_timestamp();
    if valid_from >= valid_until {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::InvalidValidityInterval,
        ));
    }
    let chain = X509Chain {
        certs: vec![certificate],
    };
    let mut policy = eudi_policy(EudiCertificateProfile::WrpacLeafV1);
    // Path discovery and trust-anchor evaluation belong to eudi-trust. All
    // leaf and algorithm profile predicates remain enabled here.
    policy.trust_anchor_requirement = TrustAnchorRequirement::None;
    screen_chain_policy_only_no_path_validation(&chain, evaluation_time, &policy).map_err(
        |_error| {
            RegistrationError::from_reason(RegistrationErrorReason::CertificateProfileMismatch)
        },
    )?;
    Ok(AuthenticatedAccessCertificateAssociation {
        leaf_certificate_digest: leaf_digest,
        binding,
        valid_from_unix_seconds: valid_from,
        valid_until_unix_seconds: valid_until,
    })
}

fn exactly_one_subject_text(
    certificate: &reallyme_trust_x509::X509Certificate,
    kind: NameAttributeKind,
) -> Result<&str, RegistrationError> {
    let mut matching = certificate
        .profile
        .subject
        .rdns
        .iter()
        .flat_map(|rdn| rdn.attributes.iter())
        .filter(|attribute| attribute.kind == kind);
    let first = matching
        .next()
        .ok_or_else(|| RegistrationError::from_reason(RegistrationErrorReason::MissingField))?;
    if matching.next().is_some() {
        return Err(RegistrationError::from_reason(
            RegistrationErrorReason::InvalidField,
        ));
    }
    match &first.value {
        NameAttributeValue::Text(value) => Ok(value),
        NameAttributeValue::Binary(_) => Err(RegistrationError::from_reason(
            RegistrationErrorReason::InvalidField,
        )),
        _ => Err(RegistrationError::from_reason(
            RegistrationErrorReason::InvalidField,
        )),
    }
}
