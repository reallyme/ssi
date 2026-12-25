// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Buf plugin transport for the SSI native projection generator.
//! Keep the descriptor bytes intact until Buf resolves custom field options.

use buffa::Message;
use buffa_descriptor::generated::{
    compiler::{code_generator_response::File, CodeGeneratorRequest, CodeGeneratorResponse},
    descriptor::FileDescriptorSet,
};
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use thiserror::Error;

const MAX_REQUEST_BYTES: usize = 32 * 1024 * 1024;
const PROTO3_OPTIONAL: u64 = 1;

#[derive(Debug, Error)]
pub(super) enum GeneratorErrorReason {
    #[error("invalid descriptor request")]
    Request,
    #[error("projection generator failed")]
    Projection,
    #[error("invalid generator response")]
    Response,
    #[error("plugin transport failed")]
    Transport,
}

pub(super) fn generate() -> Result<(), GeneratorErrorReason> {
    use GeneratorErrorReason::{Projection, Request, Response, Transport};
    let limit = MAX_REQUEST_BYTES.checked_add(1).ok_or(Request)?;
    let mut input = Vec::new();
    std::io::stdin()
        .lock()
        .take(u64::try_from(limit).map_err(|_| Request)?)
        .read_to_end(&mut input)
        .map_err(|_| Transport)?;
    if input.len() > MAX_REQUEST_BYTES {
        return Err(Request);
    }
    let request = CodeGeneratorRequest::decode_from_slice(&input).map_err(|_| Request)?;
    if request.file_to_generate.is_empty() {
        return Err(Request);
    }
    let descriptors = FileDescriptorSet {
        file: request.proto_file,
        ..Default::default()
    };
    let entries = match request.parameter.as_deref() {
        Some("wire") => vec![
            (
                "legacy_json_shapes.rs".to_owned(),
                super::generate_json_shapes::bindings(&descriptors).map_err(|_| Projection)?,
            ),
            (
                "legacy_wire_labels.rs".to_owned(),
                super::generate_legacy_values::bindings(&descriptors).map_err(|_| Projection)?,
            ),
            (
                "identity.credential.v1.signed_credential_transport.__cbor.rs".to_owned(),
                super::generate_signed_transport_fields::bindings(&descriptors)
                    .map_err(|_| Projection)?,
            ),
        ],
        Some("native") => native(&descriptors)?,
        _ => return Err(Request),
    };
    if entries.is_empty() {
        return Err(Response);
    }
    let mut response = CodeGeneratorResponse {
        supported_features: Some(PROTO3_OPTIONAL),
        ..Default::default()
    };
    for (name, content) in entries {
        if name.starts_with('/')
            || !name.ends_with(".rs")
            || name.contains("..")
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"/_-.".contains(&byte))
        {
            return Err(Response);
        }
        response.file.push(File {
            name: Some(name),
            content: Some(content),
            ..Default::default()
        });
    }
    std::io::stdout()
        .lock()
        .write_all(&response.encode_to_vec())
        .map_err(|_| Transport)
}

fn native(descriptors: &FileDescriptorSet) -> Result<Vec<(String, String)>, GeneratorErrorReason> {
    use GeneratorErrorReason::{Projection, Response, Transport};
    let mut child = Command::new("node")
        .arg("scripts/protoc-gen-ssi.mjs")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| Transport)?;
    let sent = child
        .stdin
        .take()
        .ok_or(Transport)?
        .write_all(&descriptors.encode_to_vec());
    let result = child.wait_with_output().map_err(|_| Transport)?;
    sent.map_err(|_| Transport)?;
    if !result.status.success() {
        return Err(Projection);
    }
    let response =
        CodeGeneratorResponse::decode_from_slice(&result.stdout).map_err(|_| Response)?;
    if response.error.is_some() {
        return Err(Response);
    }
    let mut entries = Vec::with_capacity(response.file.len());
    let mut paths = std::collections::BTreeSet::new();
    for file in response.file {
        let path = file.name.ok_or(Response)?;
        if !path.starts_with("crates/")
            || file.insertion_point.is_some()
            || !paths.insert(path.clone())
        {
            return Err(Response);
        }
        entries.push((path, file.content.ok_or(Response)?));
    }
    Ok(entries)
}
