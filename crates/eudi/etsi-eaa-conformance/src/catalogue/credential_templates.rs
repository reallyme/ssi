// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_ssi_proto::generated::proto::identity::eudi::v1::{
    eudi_credential_template_field::Location, eudi_credential_template_format::Identifier,
    EudiCredentialTemplate, EudiCredentialTemplateEncoding as Encoding,
    EudiCredentialTemplateField, EudiCredentialTemplateFormat, EudiCredentialTemplatePresence,
    EudiMdocTemplateIdentifier,
};

mod mdl;
mod pid;

include!("generated/credential_templates_operations_api.rs");

fn commission_credential_templates_impl() -> Vec<EudiCredentialTemplate> {
    vec![pid::template(), mdl::template()]
}

fn mdoc_profile(
    document_type: &str,
    issuer_namespace: &str,
    fields: Vec<EudiCredentialTemplateField>,
) -> EudiCredentialTemplateFormat {
    let mdoc = EudiMdocTemplateIdentifier {
        document_type: document_type.into(),
        issuer_namespace: issuer_namespace.into(),
    };
    EudiCredentialTemplateFormat {
        fields,
        identifier: Some(Identifier::MsoMdoc(Box::new(mdoc))),
        additional_mdoc_namespaces: Vec::new(),
    }
}

fn field(
    location: Location,
    encoding: Encoding,
    presence: EudiCredentialTemplatePresence,
) -> EudiCredentialTemplateField {
    EudiCredentialTemplateField {
        encoding: encoding.into(),
        presence: presence.into(),
        required_from: None,
        location: Some(location),
    }
}
