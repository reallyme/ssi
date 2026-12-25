// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use identity_core_primitives::{alg_str_to_alg, did_multikey::decode_did_multikey};
use reallyme_codec::multibase::base58btc_decode;
use reallyme_codec::multikey::parse_multikey;
use reallyme_crypto::core::Algorithm;
use reallyme_ssi_proto::generated::proto::meid::did::v1::CoreEnvelope;
use reallyme_ssi_proto::generated::proto::reallyme::crypto::v1::SignatureAlgorithm;
use std::collections::HashSet;
use zeroize::Zeroizing;

use super::{CoreHistoryError, CoreHistoryErrorReason};
use crate::identifier::core_signature_input;
use crate::validate::authority::CoreAuthority;

pub(super) fn verify_attestations(
    envelope: &CoreEnvelope,
    authority: &CoreAuthority,
) -> Result<(), CoreHistoryError> {
    let input = Zeroizing::new(
        core_signature_input(envelope.core_cbor.as_ref())
            .map_err(|_| CoreHistoryErrorReason::Limit)?,
    );
    let mut used = HashSet::new();
    for attestation in envelope.attestations.iter() {
        let selector: &str = attestation.vm.as_ref();
        if !authority
            .update_policy
            .allowed_verification_methods
            .iter()
            .any(|id| id == selector)
        {
            return Err(CoreHistoryErrorReason::Attestation.into());
        }
        let method = authority
            .verification_methods
            .iter()
            .find(|method| method.id == selector)
            .ok_or(CoreHistoryErrorReason::Policy)?;
        let label = method
            .algorithm
            .as_deref()
            .ok_or(CoreHistoryErrorReason::Policy)?;
        let (algorithm, expected) = suite(label).ok_or(CoreHistoryErrorReason::Policy)?;
        if attestation.alg.as_known() != Some(expected)
            || !used.insert(method.public_key_multibase.as_str())
        {
            return Err(CoreHistoryErrorReason::Attestation.into());
        }
        let key = raw_key(label, &method.public_key_multibase)?;
        reallyme_crypto::dispatch::verify(algorithm, &key, &input, attestation.sig.as_ref())
            .map_err(|_| CoreHistoryErrorReason::Attestation)?;
    }
    if u64::try_from(used.len()).map_err(|_| CoreHistoryErrorReason::Limit)?
        < authority.update_policy.threshold.unwrap_or(1)
    {
        return Err(CoreHistoryErrorReason::Attestation.into());
    }
    Ok(())
}

pub(super) fn raw_key(label: &str, multikey: &str) -> Result<Zeroizing<Vec<u8>>, CoreHistoryError> {
    if matches!(label, "SLH-DSA-SHA2-128s" | "SLH-DSA-SHA2-256s") {
        let algorithm = alg_str_to_alg(label).map_err(|_| CoreHistoryErrorReason::Policy)?;
        let key =
            decode_did_multikey(algorithm, multikey).map_err(|_| CoreHistoryErrorReason::Policy)?;
        return Ok(Zeroizing::new(key.public_key().to_vec()));
    }
    let shake_multicodec: Option<([u8; 2], usize)> = match label {
        "SLH-DSA-SHAKE-128s" => Some(([0xa1, 0x24], 32)),
        "SLH-DSA-SHAKE-256s" => Some(([0xa9, 0x24], 64)),
        _ => None,
    };
    if let Some((prefix, key_length)) = shake_multicodec {
        let encoded = multikey
            .strip_prefix('z')
            .filter(|body| body.len() <= 100)
            .ok_or(CoreHistoryErrorReason::Policy)?;
        let buffers =
            Zeroizing::new(base58btc_decode(encoded).map_err(|_| CoreHistoryErrorReason::Policy)?);
        let key = buffers
            .strip_prefix(prefix.as_slice())
            .filter(|key| key.len() == key_length)
            .ok_or(CoreHistoryErrorReason::Policy)?;
        return Ok(Zeroizing::new(key.to_vec()));
    }
    let key = parse_multikey(multikey).map_err(|_| CoreHistoryErrorReason::Policy)?;
    if key.algorithm_name() != label {
        return Err(CoreHistoryErrorReason::Policy.into());
    }
    Ok(Zeroizing::new(key.into_public_key()))
}

pub(super) fn suite(label: &str) -> Option<(Algorithm, SignatureAlgorithm)> {
    type Wire = SignatureAlgorithm;
    match label {
        "Ed25519" => Some((Algorithm::Ed25519, Wire::SIGNATURE_ALGORITHM_ED25519)),
        "ML-DSA-44" => Some((Algorithm::MlDsa44, Wire::SIGNATURE_ALGORITHM_ML_DSA_44)),
        "ML-DSA-65" => Some((Algorithm::MlDsa65, Wire::SIGNATURE_ALGORITHM_ML_DSA_65)),
        "ML-DSA-87" => Some((Algorithm::MlDsa87, Wire::SIGNATURE_ALGORITHM_ML_DSA_87)),
        "SLH-DSA-SHA2-128s" => Some((
            Algorithm::SlhDsaSha2_128s,
            Wire::SIGNATURE_ALGORITHM_SLH_DSA_SHA2_128S,
        )),
        "SLH-DSA-SHA2-256s" => Some((
            Algorithm::SlhDsaSha2_256s,
            Wire::SIGNATURE_ALGORITHM_SLH_DSA_SHA2_256S,
        )),
        "SLH-DSA-SHAKE-128s" => Some((
            Algorithm::SlhDsaShake128s,
            Wire::SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_128S,
        )),
        "SLH-DSA-SHAKE-256s" => Some((
            Algorithm::SlhDsaShake256s,
            Wire::SIGNATURE_ALGORITHM_SLH_DSA_SHAKE_256S,
        )),
        _ => None,
    }
}
