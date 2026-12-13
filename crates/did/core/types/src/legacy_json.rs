// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Legacy public DID domain adapters over the guarded generated contract.

use buffa::MessageField;
use reallyme_ssi_proto::generated::legacy_did_document as wire;
use reallyme_ssi_proto::generated::legacy_json::LegacyJsonValue;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::model::{
    Attestation, Controller, DIDDocument, DNSBinding, DataIntegrityProof, DomainVerification,
    Service, UpdatePolicy, VerificationMethod, WellKnownBinding,
};

impl From<&DIDDocument> for wire::LegacyDIDDocument {
    fn from(value: &DIDDocument) -> Self {
        let mut out = Self::default();
        out.context = value.context.iter().cloned().map(Into::into).collect();
        out.id = value.id.clone().into();
        out.controller = MessageField::some((&value.controller).into());
        out.also_known_as = value
            .also_known_as
            .iter()
            .cloned()
            .map(Into::into)
            .collect();
        out.sequence = value.sequence;
        out.prev = value.prev.as_ref().cloned().map(Into::into);
        out.nonce = value.nonce.as_ref().cloned().map(Into::into);
        out.hardware_bound = value.hardware_bound;
        out.biometric_protected = value.biometric_protected;
        out.user_verification_method = value
            .user_verification_method
            .as_ref()
            .cloned()
            .map(Into::into);
        out.device_model = value.device_model.as_ref().cloned().map(Into::into);
        out.core_cbor = value.core_cbor.clone().into();
        out.current_core = value.current_core.clone().into();
        out.key_history = value.key_history.iter().cloned().map(Into::into).collect();
        out.verification_method = value.verification_method.iter().map(Into::into).collect();
        out.authentication = value
            .authentication
            .iter()
            .cloned()
            .map(Into::into)
            .collect();
        out.assertion_method = value
            .assertion_method
            .iter()
            .cloned()
            .map(Into::into)
            .collect();
        out.capability_invocation = value
            .capability_invocation
            .iter()
            .cloned()
            .map(Into::into)
            .collect();
        out.key_agreement = value
            .key_agreement
            .iter()
            .cloned()
            .map(Into::into)
            .collect();
        out.service = value.service.iter().map(Into::into).collect();
        out.update_policy = MessageField::from(value.update_policy.as_ref().map(Into::into));
        out.attestations = value.attestations.iter().map(Into::into).collect();
        out.data_integrity_proof =
            MessageField::from(value.data_integrity_proof.as_ref().map(Into::into));
        out.domain_verification = value.domain_verification.iter().map(Into::into).collect();
        out.eudi_level_of_assurance = value
            .eudi_level_of_assurance
            .as_ref()
            .cloned()
            .map(Into::into);
        out.eudi_schema_version = value.eudi_schema_version.as_ref().cloned().map(Into::into);
        out
    }
}
impl From<&wire::LegacyDIDDocument> for DIDDocument {
    fn from(value: &wire::LegacyDIDDocument) -> Self {
        Self {
            context: value
                .context
                .iter()
                .map(|text| text.as_ref().to_owned())
                .collect(),
            id: value.id.as_ref().to_owned(),
            controller: (&*value.controller).into(),
            also_known_as: value
                .also_known_as
                .iter()
                .map(|text| text.as_ref().to_owned())
                .collect(),
            sequence: value.sequence,
            prev: value.prev.as_ref().map(|text| text.as_ref().to_owned()),
            nonce: value.nonce.as_ref().map(|text| text.as_ref().to_owned()),
            hardware_bound: value.hardware_bound,
            biometric_protected: value.biometric_protected,
            user_verification_method: value
                .user_verification_method
                .as_ref()
                .map(|text| text.as_ref().to_owned()),
            device_model: value
                .device_model
                .as_ref()
                .map(|text| text.as_ref().to_owned()),
            core_cbor: value.core_cbor.as_ref().to_owned(),
            current_core: value.current_core.as_ref().to_owned(),
            key_history: value
                .key_history
                .iter()
                .map(|text| text.as_ref().to_owned())
                .collect(),
            verification_method: value.verification_method.iter().map(Into::into).collect(),
            authentication: value
                .authentication
                .iter()
                .map(|text| text.as_ref().to_owned())
                .collect(),
            assertion_method: value
                .assertion_method
                .iter()
                .map(|text| text.as_ref().to_owned())
                .collect(),
            capability_invocation: value
                .capability_invocation
                .iter()
                .map(|text| text.as_ref().to_owned())
                .collect(),
            key_agreement: value
                .key_agreement
                .iter()
                .map(|text| text.as_ref().to_owned())
                .collect(),
            service: value.service.iter().map(Into::into).collect(),
            update_policy: value.update_policy.as_option().map(Into::into),
            attestations: value.attestations.iter().map(Into::into).collect(),
            data_integrity_proof: value.data_integrity_proof.as_option().map(Into::into),
            domain_verification: value.domain_verification.iter().map(Into::into).collect(),
            eudi_level_of_assurance: value
                .eudi_level_of_assurance
                .as_ref()
                .map(|text| text.as_ref().to_owned()),
            eudi_schema_version: value
                .eudi_schema_version
                .as_ref()
                .map(|text| text.as_ref().to_owned()),
        }
    }
}
impl Serialize for DIDDocument {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        wire::LegacyDIDDocument::from(self).serialize(serializer)
    }
}
impl<'de> Deserialize<'de> for DIDDocument {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        wire::LegacyDIDDocument::deserialize(deserializer).map(|value| Self::from(&value))
    }
}

impl From<&VerificationMethod> for wire::LegacyVerificationMethod {
    fn from(value: &VerificationMethod) -> Self {
        let mut out = Self::default();
        out.id = value.id.clone().into();
        out.vm_type = value.vm_type.clone().into();
        out.controller = value.controller.clone().into();
        out.public_key_multibase = value.public_key_multibase.clone().into();
        out.algorithm = value.algorithm.as_ref().cloned().map(Into::into);
        out
    }
}
impl From<&wire::LegacyVerificationMethod> for VerificationMethod {
    fn from(value: &wire::LegacyVerificationMethod) -> Self {
        Self {
            id: value.id.as_ref().to_owned(),
            vm_type: value.vm_type.as_ref().to_owned(),
            controller: value.controller.as_ref().to_owned(),
            public_key_multibase: value.public_key_multibase.as_ref().to_owned(),
            algorithm: value
                .algorithm
                .as_ref()
                .map(|text| text.as_ref().to_owned()),
        }
    }
}
impl Serialize for VerificationMethod {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        wire::LegacyVerificationMethod::from(self).serialize(serializer)
    }
}
impl<'de> Deserialize<'de> for VerificationMethod {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        wire::LegacyVerificationMethod::deserialize(deserializer).map(|value| Self::from(&value))
    }
}

impl From<&Service> for wire::LegacyService {
    fn from(value: &Service) -> Self {
        let mut out = Self::default();
        out.id = value.id.clone().into();
        out.service_type = value.service_type.clone().into();
        out.service_endpoint =
            MessageField::some(LegacyJsonValue::from_json_value(&value.service_endpoint));
        out
    }
}
impl From<&wire::LegacyService> for Service {
    fn from(value: &wire::LegacyService) -> Self {
        Self {
            id: value.id.as_ref().to_owned(),
            service_type: value.service_type.as_ref().to_owned(),
            service_endpoint: value.service_endpoint.to_json_value(),
        }
    }
}
impl Serialize for Service {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        wire::LegacyService::from(self).serialize(serializer)
    }
}
impl<'de> Deserialize<'de> for Service {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        wire::LegacyService::deserialize(deserializer).map(|value| Self::from(&value))
    }
}

impl From<&UpdatePolicy> for wire::LegacyUpdatePolicy {
    fn from(value: &UpdatePolicy) -> Self {
        let mut out = Self::default();
        out.allowed_verification_methods = value
            .allowed_verification_methods
            .iter()
            .cloned()
            .map(Into::into)
            .collect();
        out.threshold = value.threshold;
        out
    }
}
impl From<&wire::LegacyUpdatePolicy> for UpdatePolicy {
    fn from(value: &wire::LegacyUpdatePolicy) -> Self {
        Self {
            allowed_verification_methods: value
                .allowed_verification_methods
                .iter()
                .map(|text| text.as_ref().to_owned())
                .collect(),
            threshold: value.threshold,
        }
    }
}
impl Serialize for UpdatePolicy {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        wire::LegacyUpdatePolicy::from(self).serialize(serializer)
    }
}
impl<'de> Deserialize<'de> for UpdatePolicy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        wire::LegacyUpdatePolicy::deserialize(deserializer).map(|value| Self::from(&value))
    }
}

impl From<&Attestation> for wire::LegacyAttestation {
    fn from(value: &Attestation) -> Self {
        let mut out = Self::default();
        out.alg = value.alg.clone().into();
        out.vm = value.vm.clone().into();
        out.sig = value.sig.clone().into();
        out
    }
}
impl From<&wire::LegacyAttestation> for Attestation {
    fn from(value: &wire::LegacyAttestation) -> Self {
        Self {
            alg: value.alg.as_ref().to_owned(),
            vm: value.vm.as_ref().to_owned(),
            sig: value.sig.as_ref().to_owned(),
        }
    }
}
impl Serialize for Attestation {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        wire::LegacyAttestation::from(self).serialize(serializer)
    }
}
impl<'de> Deserialize<'de> for Attestation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        wire::LegacyAttestation::deserialize(deserializer).map(|value| Self::from(&value))
    }
}

impl From<&DataIntegrityProof> for wire::LegacyDataIntegrityProof {
    fn from(value: &DataIntegrityProof) -> Self {
        let mut out = Self::default();
        out.proof_type = value.proof_type.clone().into();
        out.cryptosuite = value.cryptosuite.as_ref().cloned().map(Into::into);
        out.proof_purpose = value.proof_purpose.as_ref().cloned().map(Into::into);
        out.verification_method = value.verification_method.as_ref().cloned().map(Into::into);
        out.created = value.created.as_ref().cloned().map(Into::into);
        out.jws = value.jws.as_ref().cloned().map(Into::into);
        out
    }
}
impl From<&wire::LegacyDataIntegrityProof> for DataIntegrityProof {
    fn from(value: &wire::LegacyDataIntegrityProof) -> Self {
        Self {
            proof_type: value.proof_type.as_ref().to_owned(),
            cryptosuite: value
                .cryptosuite
                .as_ref()
                .map(|text| text.as_ref().to_owned()),
            proof_purpose: value
                .proof_purpose
                .as_ref()
                .map(|text| text.as_ref().to_owned()),
            verification_method: value
                .verification_method
                .as_ref()
                .map(|text| text.as_ref().to_owned()),
            created: value.created.as_ref().map(|text| text.as_ref().to_owned()),
            jws: value.jws.as_ref().map(|text| text.as_ref().to_owned()),
        }
    }
}
impl Serialize for DataIntegrityProof {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        wire::LegacyDataIntegrityProof::from(self).serialize(serializer)
    }
}
impl<'de> Deserialize<'de> for DataIntegrityProof {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        wire::LegacyDataIntegrityProof::deserialize(deserializer).map(|value| Self::from(&value))
    }
}

impl From<&DomainVerification> for wire::LegacyDomainVerification {
    fn from(value: &DomainVerification) -> Self {
        let mut out = Self::default();
        out.verification_type = value.verification_type.clone().into();
        out.method = value.method.clone().into();
        out.domain = value.domain.clone().into();
        out.dns = MessageField::from(value.dns.as_ref().map(Into::into));
        out.wellknown = MessageField::from(value.wellknown.as_ref().map(Into::into));
        out
    }
}
impl From<&wire::LegacyDomainVerification> for DomainVerification {
    fn from(value: &wire::LegacyDomainVerification) -> Self {
        Self {
            verification_type: value.verification_type.as_ref().to_owned(),
            method: value.method.as_ref().to_owned(),
            domain: value.domain.as_ref().to_owned(),
            dns: value.dns.as_option().map(Into::into),
            wellknown: value.wellknown.as_option().map(Into::into),
        }
    }
}
impl Serialize for DomainVerification {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        wire::LegacyDomainVerification::from(self).serialize(serializer)
    }
}
impl<'de> Deserialize<'de> for DomainVerification {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        wire::LegacyDomainVerification::deserialize(deserializer).map(|value| Self::from(&value))
    }
}

impl From<&DNSBinding> for wire::LegacyDNSBinding {
    fn from(value: &DNSBinding) -> Self {
        let mut out = Self::default();
        out.record_name = value.record_name.clone().into();
        out.txt_value = value.txt_value.clone().into();
        out
    }
}
impl From<&wire::LegacyDNSBinding> for DNSBinding {
    fn from(value: &wire::LegacyDNSBinding) -> Self {
        Self {
            record_name: value.record_name.as_ref().to_owned(),
            txt_value: value.txt_value.as_ref().to_owned(),
        }
    }
}
impl Serialize for DNSBinding {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        wire::LegacyDNSBinding::from(self).serialize(serializer)
    }
}
impl<'de> Deserialize<'de> for DNSBinding {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        wire::LegacyDNSBinding::deserialize(deserializer).map(|value| Self::from(&value))
    }
}

impl From<&WellKnownBinding> for wire::LegacyWellKnownBinding {
    fn from(value: &WellKnownBinding) -> Self {
        let mut out = Self::default();
        out.uri = value.uri.clone().into();
        out.content = value.content.clone().into();
        out
    }
}
impl From<&wire::LegacyWellKnownBinding> for WellKnownBinding {
    fn from(value: &wire::LegacyWellKnownBinding) -> Self {
        Self {
            uri: value.uri.as_ref().to_owned(),
            content: value.content.as_ref().to_owned(),
        }
    }
}
impl Serialize for WellKnownBinding {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        wire::LegacyWellKnownBinding::from(self).serialize(serializer)
    }
}
impl<'de> Deserialize<'de> for WellKnownBinding {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        wire::LegacyWellKnownBinding::deserialize(deserializer).map(|value| Self::from(&value))
    }
}

impl From<&Controller> for wire::LegacyController {
    fn from(value: &Controller) -> Self {
        use wire::__buffa::oneof::legacy_controller::Kind;
        let kind = match value {
            Controller::Single(text) => Kind::Single(text.clone().into()),
            Controller::Multiple(texts) => {
                let mut values = wire::LegacyControllers::default();
                values.values = texts.iter().cloned().map(Into::into).collect();
                Kind::Multiple(Box::new(values))
            }
        };
        Self::default().with_kind(kind)
    }
}
impl From<&wire::LegacyController> for Controller {
    fn from(value: &wire::LegacyController) -> Self {
        use wire::__buffa::oneof::legacy_controller::Kind;
        match &value.kind {
            Some(Kind::Single(text)) => Self::Single(text.as_ref().to_owned()),
            Some(Kind::Multiple(texts)) => Self::Multiple(
                texts
                    .values
                    .iter()
                    .map(|text| text.as_ref().to_owned())
                    .collect(),
            ),
            None => Self::default(),
        }
    }
}
impl Serialize for Controller {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        wire::LegacyController::from(self).serialize(serializer)
    }
}
impl<'de> Deserialize<'de> for Controller {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        wire::LegacyController::deserialize(deserializer).map(|value| Self::from(&value))
    }
}
