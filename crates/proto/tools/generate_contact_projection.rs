// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt::Write;
use std::path::Path;

use buffa::Message;
use buffa_descriptor::generated::descriptor::{
    field_descriptor_proto::{Label, Type},
    FileDescriptorSet,
};

use super::GenerationError;

const CONTACT_PACKAGE: &str = "identity.contact.v1";
const CONTACT_PROJECTIONS: [(&str, &str); 2] = [
    ("ContactMessage", "MAX_CONTACT_MESSAGE_CBOR_BYTES"),
    ("ContactFrame", "MAX_CONTACT_FRAME_CBOR_BYTES"),
];

pub(super) fn write_bindings(descriptor_path: &Path, output: &Path) -> Result<(), GenerationError> {
    let bytes = std::fs::read(descriptor_path).map_err(|_| GenerationError::ReadDescriptor)?;
    let descriptors = FileDescriptorSet::decode_from_slice(&bytes)
        .map_err(|_| GenerationError::ReadDescriptor)?;
    let mut bindings = String::from(concat!(
        "// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved\n",
        "//\n",
        "// SPDX-License-Identifier: MIT OR Apache-2.0\n",
        "\n",
        "// Generated from identity/contact/v1/contact.proto. DO NOT EDIT.\n",
    ));
    for (name, limit) in CONTACT_PROJECTIONS {
        let message = descriptors
            .file
            .iter()
            .filter(|file| file.package.as_deref() == Some(CONTACT_PACKAGE))
            .flat_map(|file| &file.message_type)
            .find(|message| message.name.as_deref() == Some(name))
            .ok_or(GenerationError::UnsupportedContactSchema)?;
        if message.field.is_empty() {
            return Err(GenerationError::UnsupportedContactSchema);
        }
        let mut fields: Vec<_> = message.field.iter().collect();
        fields.sort_by_key(|field| field.number);
        writeln!(
            bindings,
            "\ncontact_projection! {{\n    pb::{name}, {limit},"
        )
        .map_err(|_| GenerationError::WriteContactProjection)?;
        for field in fields {
            let name = field
                .name
                .as_deref()
                .ok_or(GenerationError::UnsupportedContactSchema)?;
            if field.label != Some(Label::LABEL_OPTIONAL)
                || !field.number.is_some_and(|number| number > 0)
            {
                return Err(GenerationError::UnsupportedContactSchema);
            }
            let format = match (
                field.r#type,
                field.proto3_optional.unwrap_or_default(),
                field.oneof_index,
            ) {
                (Some(Type::TYPE_BYTES), false, None) => "octets",
                (Some(Type::TYPE_STRING | Type::TYPE_UINT32 | Type::TYPE_UINT64), false, None) => {
                    "scalar"
                }
                (Some(Type::TYPE_STRING), true, Some(_)) => "optional",
                _ => return Err(GenerationError::UnsupportedContactSchema),
            };
            writeln!(bindings, "    {name}: {format},")
                .map_err(|_| GenerationError::WriteContactProjection)?;
        }
        bindings.push_str("}\n");
    }
    std::fs::write(output, bindings).map_err(|_| GenerationError::WriteContactProjection)
}
