// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::MessageField;
use identity_core_primitives::algorithm_map::{alg_str_to_alg, alg_to_did_alg_str};
use identity_core_primitives::Algorithm;
use reallyme_did_types::VerificationMethod as JsonVM;
use reallyme_ssi_proto::generated::proto::meid::did::v1::VerificationMethod as PbVM;
use reallyme_ssi_proto::generated::proto::reallyme::crypto::v1::__buffa::oneof::crypto_algorithm_identifier;
use reallyme_ssi_proto::generated::proto::reallyme::crypto::v1::{
    CryptoAlgorithmIdentifier, MulticodecKeyAlgorithm,
};

use crate::did::DidProtoCodecError;

/// JSON-domain verification method to did:me protobuf.
pub fn vm_to_proto(vm: &JsonVM) -> Result<PbVM, DidProtoCodecError> {
    let alg = vm
        .algorithm
        .as_deref()
        .ok_or(DidProtoCodecError::MissingRequiredField)?;

    Ok(PbVM {
        id: vm.id.clone().into(),
        r#type: vm.vm_type.clone().into(),
        controller: vm.controller.clone().into(),
        public_key_multibase: vm.public_key_multibase.clone().into(),
        algorithm: MessageField::some(algorithm_to_proto(alg)?),
    })
}

/// did:me protobuf verification method to JSON-domain model.
pub fn vm_from_proto(p: &PbVM) -> Result<JsonVM, DidProtoCodecError> {
    let algorithm = p
        .algorithm
        .as_option()
        .ok_or(DidProtoCodecError::MissingRequiredField)
        .and_then(algorithm_from_proto)?;
    Ok(JsonVM {
        id: p.id.as_ref().to_owned(),
        vm_type: p.r#type.as_ref().to_owned(),
        controller: p.controller.as_ref().to_owned(),
        public_key_multibase: p.public_key_multibase.as_ref().to_owned(),
        algorithm: Some(algorithm),
    })
}

pub(crate) fn algorithm_to_proto(
    value: &str,
) -> Result<CryptoAlgorithmIdentifier, DidProtoCodecError> {
    alg_str_to_alg(value)
        .map(Algorithm::to_proto)
        .map_err(|_| DidProtoCodecError::UnsupportedAlgorithm)
}

fn algorithm_from_proto(value: &CryptoAlgorithmIdentifier) -> Result<String, DidProtoCodecError> {
    let algorithm = value
        .algorithm
        .as_ref()
        .ok_or(DidProtoCodecError::MissingRequiredField)?;
    let semantic = match algorithm {
        crypto_algorithm_identifier::Algorithm::MulticodecKey(multicodec) => {
            match multicodec.as_known() {
                Some(MulticodecKeyAlgorithm::Ed25519Pub) => Algorithm::Ed25519,
                Some(MulticodecKeyAlgorithm::X25519Pub) => Algorithm::X25519,
                Some(MulticodecKeyAlgorithm::Secp256k1Pub) => Algorithm::Secp256k1,
                Some(MulticodecKeyAlgorithm::P256Pub) => Algorithm::P256,
                Some(MulticodecKeyAlgorithm::MlKem768Pub) => Algorithm::MlKem768,
                Some(MulticodecKeyAlgorithm::MlKem1024Pub) => Algorithm::MlKem1024,
                Some(MulticodecKeyAlgorithm::MlDsa87Pub) => Algorithm::MlDsa87,
                _ => return Err(DidProtoCodecError::UnsupportedAlgorithm),
            }
        }
        _ => Algorithm::from_proto(value).map_err(|_| DidProtoCodecError::UnsupportedAlgorithm)?,
    };

    Ok(alg_to_did_alg_str(semantic).to_owned())
}
