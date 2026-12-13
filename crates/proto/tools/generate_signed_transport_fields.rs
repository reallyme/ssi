// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt::Write;
use std::path::Path;

use buffa_descriptor::generated::descriptor::{
    field_descriptor_proto::{Label, Type},
    FileDescriptorSet,
};

use super::GenerationError;

const SCHEMA: &str = "identity/credential/v1/signed_credential_transport.proto";

pub(super) fn write_bindings(
    descriptors: &FileDescriptorSet,
    output: &Path,
) -> Result<(), GenerationError> {
    let message = descriptors
        .file
        .iter()
        .filter(|file| file.name.as_deref() == Some(SCHEMA))
        .flat_map(|file| &file.message_type)
        .find(|message| message.name.as_deref() == Some("SignedCredentialTransport"))
        .ok_or(GenerationError::UnsupportedSignedTransportSchema)?;
    // The historical map has exactly three required entries. A schema change
    // must be reviewed with the adapter before it can affect signed transports.
    if message.field.len() != 3 {
        return Err(GenerationError::UnsupportedSignedTransportSchema);
    }

    let mut bindings = String::from(concat!(
        "// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved\n",
        "//\n",
        "// SPDX-License-Identifier: MIT OR Apache-2.0\n\n",
    ));
    writeln!(bindings, "// Generated from {SCHEMA}. DO NOT EDIT.\n")
        .map_err(|_| GenerationError::WriteSignedTransportFields)?;
    bindings.push_str(
        "use super::proto::identity::credential::v1::SignedCredentialTransport;\n\n\
         impl SignedCredentialTransport {\n",
    );
    let mut longest = 0;
    for field in &message.field {
        let name = field
            .name
            .as_deref()
            .ok_or(GenerationError::UnsupportedSignedTransportSchema)?;
        if field.label != Some(Label::LABEL_OPTIONAL)
            || field.r#type != Some(Type::TYPE_BYTES)
            || field.proto3_optional != Some(true)
        {
            return Err(GenerationError::UnsupportedSignedTransportSchema);
        }
        longest = longest.max(name.len());
        let constant = name.to_ascii_uppercase();
        writeln!(
            bindings,
            "    /// Historical CBOR map key for `{name}`.\n    pub const CBOR_KEY_{constant}: &str = \"{name}\";"
        )
        .map_err(|_| GenerationError::WriteSignedTransportFields)?;
    }
    writeln!(
        bindings,
        "    /// Maximum byte length of a historical CBOR map key.\n    pub const MAX_CBOR_KEY_BYTES: usize = {longest};\n}}"
    )
    .map_err(|_| GenerationError::WriteSignedTransportFields)?;
    std::fs::write(output, bindings).map_err(|_| GenerationError::WriteSignedTransportFields)
}
