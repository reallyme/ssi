// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Syntax facts for repository architecture checks; policy stays in the caller.

mod manifest;
mod model;
mod rust;

use std::io::{Read, Write};
use std::process::ExitCode;

use model::{Input, Output};
use thiserror::Error;

const MAX_INPUT_BYTES: u64 = 67_108_864;
const MAX_SYNTAX_NESTING: usize = 128;
const MAX_SOURCE_BYTES: usize = 262_144;
const MAX_SOURCE_PATH_BYTES: usize = 4096;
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
    let input: Input = serde_json::from_slice(&input).map_err(|_| InspectorError {
        reason: ErrorReason::InvalidInput,
    })?;
    if input
        .rust
        .iter()
        .chain(&input.manifests)
        .any(|file| file.source.len() > MAX_SOURCE_BYTES || file.path.len() > MAX_SOURCE_PATH_BYTES)
    {
        return Err(InspectorError {
            reason: ErrorReason::InputLimit,
        });
    }
    let mut output = Output::default();
    let mut fact_bytes = 0usize;
    for (index, file) in input.rust.iter().enumerate() {
        let tokens = file
            .source
            .parse::<proc_macro2::TokenStream>()
            .map_err(|_| InspectorError {
                reason: ErrorReason::InvalidRust(index),
            })?;
        if !bounded_nesting(tokens, 0) {
            return Err(InspectorError {
                reason: ErrorReason::InvalidRust(index),
            });
        }
        let facts = rust::inspect(file).map_err(|_| InspectorError {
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
        output
            .manifests
            .push(manifest::inspect(file).map_err(|_| InspectorError {
                reason: ErrorReason::InvalidToml(index),
            })?);
    }
    let encoded = serde_json::to_vec(&output).map_err(|_| InspectorError {
        reason: ErrorReason::OutputIo,
    })?;
    std::io::stdout()
        .write_all(&encoded)
        .map_err(|_| InspectorError {
            reason: ErrorReason::OutputIo,
        })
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
