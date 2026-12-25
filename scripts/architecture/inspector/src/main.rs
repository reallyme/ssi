// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Syntax facts for repository architecture checks; policy stays in the caller.

mod generated;
mod manifest;
mod rust;

use std::io::{Read, Write};
use std::process::ExitCode;

use buffa::json::GuardedJsonMessage;
use generated::ssi::inspection::v1 as model;
use model::{Input, Output, Source};
use thiserror::Error;

const MAX_INPUT_BYTES: u64 = 67_108_864;
const MAX_INVENTORY_DEPTH: u32 = 4;
const MAX_SYNTAX_NESTING: usize = 128;
const MAX_SOURCE_BYTES: usize = 262_144;
const MAX_SOURCE_PATH_BYTES: usize = 4096;
const MAX_OUTPUT_BYTES: usize = 128 * 1024 * 1024;
const MAX_FACT_BYTES: usize = 67_108_864;

fn bounded_nesting(stream: proc_macro2::TokenStream, depth: usize) -> bool {
    if depth > MAX_SYNTAX_NESTING {
        return false;
    }
    stream.into_iter().all(|token| match token {
        proc_macro2::TokenTree::Group(group) => depth
            .checked_add(1)
            .is_some_and(|next| bounded_nesting(group.stream(), next)),
        _ => true,
    })
}

#[derive(Debug, Error)]
#[error("architecture inspection failed: {reason}")]
struct InspectorError {
    reason: ErrorReason,
}

#[derive(Debug, Error)]
enum ErrorReason {
    #[error("input I/O")]
    InputIo,
    #[error("input limit")]
    InputLimit,
    #[error("invalid input document")]
    InvalidInput,
    #[error("invalid Rust source at input index {0}")]
    InvalidRust(usize),
    #[error("invalid TOML at input index {0}")]
    InvalidToml(usize),
    #[error("output I/O")]
    OutputIo,
}

fn inspect() -> Result<(), InspectorError> {
    let mut input = Vec::new();
    std::io::stdin()
        .take(MAX_INPUT_BYTES)
        .read_to_end(&mut input)
        .map_err(|_| InspectorError {
            reason: ErrorReason::InputIo,
        })?;
    let limit = usize::try_from(MAX_INPUT_BYTES).map_err(|_| InspectorError {
        reason: ErrorReason::InputLimit,
    })?;
    if input.len() >= limit {
        return Err(InspectorError {
            reason: ErrorReason::InputLimit,
        });
    }
    let input = decode_inventory(&input, limit)?;
    let output = inspect_files(input)?;
    let encoded = output
        .guarded_json_bytes(MAX_OUTPUT_BYTES)
        .map_err(|_| InspectorError {
            reason: ErrorReason::OutputIo,
        })?;
    std::io::stdout()
        .write_all(&encoded)
        .map_err(|_| InspectorError {
            reason: ErrorReason::OutputIo,
        })
}

fn decode_inventory(input: &[u8], limit: usize) -> Result<Input, InspectorError> {
    let input: Input = buffa::DecodeOptions::default()
        .with_max_message_size(limit)
        .with_element_memory_limit(limit)
        .with_recursion_limit(MAX_INVENTORY_DEPTH)
        .decode_json_from_slice(input)
        .map_err(|_| InspectorError {
            reason: ErrorReason::InvalidInput,
        })?;
    // ProtoJSON omits empty lists. Check the independent counts before
    // treating an absent list as an empty repository.
    if input.rust_count.and_then(|n| usize::try_from(n).ok()) != Some(input.rust.len())
        || input.manifest_count.and_then(|n| usize::try_from(n).ok()) != Some(input.manifests.len())
    {
        return Err(InspectorError {
            reason: ErrorReason::InvalidInput,
        });
    }
    Ok(input)
}

fn checked_source(file: &Source) -> Result<&str, InspectorError> {
    let source = file
        .source
        .as_deref()
        .filter(|_| !file.path.is_empty())
        .ok_or(InspectorError {
            reason: ErrorReason::InvalidInput,
        })?;
    if source.len() > MAX_SOURCE_BYTES || file.path.len() > MAX_SOURCE_PATH_BYTES {
        return Err(InspectorError {
            reason: ErrorReason::InputLimit,
        });
    }
    Ok(source)
}

fn inspect_files(input: Input) -> Result<Output, InspectorError> {
    let mut output = Output::default();
    let mut fact_bytes = 0usize;
    for (index, file) in input.rust.iter().enumerate() {
        let source = checked_source(file)?;
        let tokens = source
            .parse::<proc_macro2::TokenStream>()
            .map_err(|_| InspectorError {
                reason: ErrorReason::InvalidRust(index),
            })?;
        if !bounded_nesting(tokens, 0) {
            return Err(InspectorError {
                reason: ErrorReason::InvalidRust(index),
            });
        }
        let facts = rust::inspect(&file.path, source).map_err(|_| InspectorError {
            reason: ErrorReason::InvalidRust(index),
        })?;
        for size in facts
            .observations
            .iter()
            .map(|value| value.tokens.len())
            .chain(facts.paths.iter().flat_map(|value| {
                core::iter::once(value.symbol.len()).chain(value.segments.iter().map(String::len))
            }))
        {
            fact_bytes = fact_bytes
                .checked_add(size)
                .filter(|size| *size <= MAX_FACT_BYTES)
                .ok_or(InspectorError {
                    reason: ErrorReason::InputLimit,
                })?;
        }
        output.rust.push(facts);
    }
    for (index, file) in input.manifests.iter().enumerate() {
        output.manifests.push(
            manifest::inspect(&file.path, checked_source(file)?).map_err(|_| InspectorError {
                reason: ErrorReason::InvalidToml(index),
            })?,
        );
    }
    Ok(output)
}

fn main() -> ExitCode {
    match inspect() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Only fixed reason text and an input ordinal leave the parser;
            // syntax diagnostics can contain literals and must stay private.
            let _ = writeln!(std::io::stderr(), "{error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests;
