// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    validate_x5chain_issuer_auth_with_policy, MdocEnvelopeError, MdocIssuerAuthenticationPolicy,
    MdocIssuerAuthenticationSuite, MdocIssuerCertificatePathValidation, MdocIssuerSignedDocument,
    MdocValidationProfile, VerifiedMdoc,
};

/// Verify an issuer-signed document using an explicit ISO suite allowlist.
///
/// The trust callback authenticates the path, signer profile and revocation
/// evidence at the supplied MSO signing time. SSI binds the returned suite/key
/// to the original leaf, verifies issuerAuth and disclosed item digests, and
/// checks MSO and IACA validity at `now_unix`. The selected ISO edition controls
/// received encoding, RFU, version, and digest-ID admission as in existing APIs.
pub fn verify_issuer_signed_mdoc_with_x5chain_policy(
    document: &MdocIssuerSignedDocument,
    profile: MdocValidationProfile,
    policy: &MdocIssuerAuthenticationPolicy,
    certificate_path_resolver: impl FnOnce(
        MdocIssuerAuthenticationSuite,
        &[Vec<u8>],
        u64,
    ) -> Option<MdocIssuerCertificatePathValidation>,
    now_unix: u64,
) -> Result<VerifiedMdoc, MdocEnvelopeError> {
    let receipt = validate_x5chain_issuer_auth_with_policy(
        &document.issuer_signed.issuer_auth,
        profile,
        policy,
        certificate_path_resolver,
    )?;
    let verified =
        super::verified_mdoc_from_mso_cbor_with_profile(document, &receipt.payload, profile)?;
    super::validate_mso_time(&verified.mobile_security_object().validity_info, now_unix)?;
    if now_unix < receipt.iaca_not_before_unix || now_unix > receipt.iaca_not_after_unix {
        return Err(MdocEnvelopeError::InvalidSignature);
    }
    Ok(verified)
}
