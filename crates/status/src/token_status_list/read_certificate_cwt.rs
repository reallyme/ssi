// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_codec::cbor::general::{validate_exact, Frame, Limits, MajorType, Profile};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::model::{
    TokenStatusListError, TokenStatusListInvalidReason, MAX_STATUS_URI_BYTES,
    MAX_TOKEN_STATUS_CWT_BYTES,
};

pub(super) const SUBJECT: u64 = 2;
pub(super) const EXPIRATION: u64 = 4;
pub(super) const ISSUED_AT: u64 = 6;
pub(super) const IDENTIFIER_LIST: u64 = 65_530;
pub(super) const STATUS_LIST: u64 = 65_533;
pub(super) const TTL: u64 = 65_534;
const MAX_LIST_DEPTH: usize = 32;

pub(super) fn invalid() -> TokenStatusListError {
    TokenStatusListError::InvalidInput(TokenStatusListInvalidReason::InvalidCwtClaims)
}

pub(super) fn payload(bytes: &[u8]) -> Result<Frame<'_>, TokenStatusListError> {
    let limits = Limits::default()
        .with_input_bytes(MAX_TOKEN_STATUS_CWT_BYTES)
        .and_then(|limits| limits.with_depth(MAX_LIST_DEPTH))
        .map_err(|error| {
            TokenStatusListError::Upstream(
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::codec_general_cbor(
                    error.reason(),
                    invalid().into(),
                ),
            )
        })?;
    let item = validate_exact(bytes, Profile::received(), limits).map_err(|error| {
        TokenStatusListError::Upstream(
            reallyme_ssi_proto::upstream_failure::UpstreamFailure::codec_general_cbor(
                error.reason(),
                invalid().into(),
            ),
        )
    })?;
    // Return a fresh borrowed frame, keeping all validity work in the shared codec.
    let frame =
        reallyme_codec::cbor::general::frame_exact(bytes, limits, Profile::received().lengths())
            .map_err(|error| {
                TokenStatusListError::Upstream(
                    reallyme_ssi_proto::upstream_failure::UpstreamFailure::codec_general_cbor(
                        error.reason(),
                        invalid().into(),
                    ),
                )
            })?;
    if item.frame().header().major_type() != MajorType::Map {
        return Err(invalid());
    }
    Ok(frame)
}

pub(super) fn integer_member<'a>(
    map: &Frame<'a>,
    label: u64,
) -> Result<Option<Frame<'a>>, TokenStatusListError> {
    member(map, |key| {
        if key.header().major_type() != MajorType::Unsigned {
            return Ok(false);
        }
        Ok(key
            .integer()
            .map_err(|error| {
                TokenStatusListError::Upstream(
                    reallyme_ssi_proto::upstream_failure::UpstreamFailure::codec_general_cbor(
                        error.reason(),
                        invalid().into(),
                    ),
                )
            })?
            .argument()
            == label)
    })
}

pub(super) fn text_member<'a>(
    map: &Frame<'a>,
    name: &str,
) -> Result<Option<Frame<'a>>, TokenStatusListError> {
    member(map, |key| {
        Ok(key.header().major_type() == MajorType::Text
            && text(key, MAX_STATUS_URI_BYTES)?.as_str() == name)
    })
}

pub(super) fn text_members_only(
    map: &Frame<'_>,
    allowed: &[&str],
) -> Result<(), TokenStatusListError> {
    if map.header().major_type() != MajorType::Map {
        return Err(invalid());
    }
    let mut fields = map.children().map_err(|error| {
        TokenStatusListError::Upstream(
            reallyme_ssi_proto::upstream_failure::UpstreamFailure::codec_general_cbor(
                error.reason(),
                invalid().into(),
            ),
        )
    })?;
    while let Some(key) = fields.next() {
        let key = key.map_err(|error| {
            TokenStatusListError::Upstream(
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::codec_general_cbor(
                    error.reason(),
                    invalid().into(),
                ),
            )
        })?;
        let key = text(&key, MAX_STATUS_URI_BYTES)?;
        if !allowed.contains(&key.as_str()) {
            return Err(invalid());
        }
        let _ = fields.next().ok_or_else(invalid)?.map_err(|error| {
            TokenStatusListError::Upstream(
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::codec_general_cbor(
                    error.reason(),
                    invalid().into(),
                ),
            )
        })?;
    }
    Ok(())
}

fn member<'a>(
    map: &Frame<'a>,
    matches: impl Fn(&Frame<'_>) -> Result<bool, TokenStatusListError>,
) -> Result<Option<Frame<'a>>, TokenStatusListError> {
    if map.header().major_type() != MajorType::Map {
        return Err(invalid());
    }
    let mut fields = map.children().map_err(|error| {
        TokenStatusListError::Upstream(
            reallyme_ssi_proto::upstream_failure::UpstreamFailure::codec_general_cbor(
                error.reason(),
                invalid().into(),
            ),
        )
    })?;
    let mut found = None;
    while let Some(key) = fields.next() {
        let key = key.map_err(|error| {
            TokenStatusListError::Upstream(
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::codec_general_cbor(
                    error.reason(),
                    invalid().into(),
                ),
            )
        })?;
        let value = fields.next().ok_or_else(invalid)?.map_err(|error| {
            TokenStatusListError::Upstream(
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::codec_general_cbor(
                    error.reason(),
                    invalid().into(),
                ),
            )
        })?;
        if matches(&key)? {
            if found.is_some() {
                return Err(invalid());
            }
            found = Some(value);
        }
    }
    Ok(found)
}

pub(super) fn unsigned(value: &Frame<'_>) -> Result<u64, TokenStatusListError> {
    if value.header().major_type() != MajorType::Unsigned {
        return Err(invalid());
    }
    Ok(value
        .integer()
        .map_err(|error| {
            TokenStatusListError::Upstream(
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::codec_general_cbor(
                    error.reason(),
                    invalid().into(),
                ),
            )
        })?
        .argument())
}

pub(super) fn text(
    frame: &Frame<'_>,
    maximum: usize,
) -> Result<Zeroizing<String>, TokenStatusListError> {
    if frame.header().major_type() != MajorType::Text {
        return Err(invalid());
    }
    let mut output = Zeroizing::new(String::new());
    output
        .try_reserve_exact(frame.received_bytes().len())
        .map_err(|_| invalid())?;
    for chunk in frame.string_chunks().map_err(|error| {
        TokenStatusListError::Upstream(
            reallyme_ssi_proto::upstream_failure::UpstreamFailure::codec_general_cbor(
                error.reason(),
                invalid().into(),
            ),
        )
    })? {
        let bytes = chunk.map_err(|error| {
            TokenStatusListError::Upstream(
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::codec_general_cbor(
                    error.reason(),
                    invalid().into(),
                ),
            )
        })?;
        let length = output.len().checked_add(bytes.len()).ok_or_else(invalid)?;
        if length > maximum {
            return Err(invalid());
        }
        output.push_str(core::str::from_utf8(bytes).map_err(|_| invalid())?);
    }
    Ok(output)
}

pub(super) fn bytes(
    frame: &Frame<'_>,
    maximum: usize,
) -> Result<Zeroizing<Vec<u8>>, TokenStatusListError> {
    if frame.header().major_type() != MajorType::Bytes {
        return Err(invalid());
    }
    let mut output = Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(frame.received_bytes().len())
        .map_err(|_| invalid())?;
    for chunk in frame.string_chunks().map_err(|error| {
        TokenStatusListError::Upstream(
            reallyme_ssi_proto::upstream_failure::UpstreamFailure::codec_general_cbor(
                error.reason(),
                invalid().into(),
            ),
        )
    })? {
        let chunk = chunk.map_err(|error| {
            TokenStatusListError::Upstream(
                reallyme_ssi_proto::upstream_failure::UpstreamFailure::codec_general_cbor(
                    error.reason(),
                    invalid().into(),
                ),
            )
        })?;
        let length = output.len().checked_add(chunk.len()).ok_or_else(invalid)?;
        if length > maximum {
            return Err(invalid());
        }
        output.extend_from_slice(chunk);
    }
    Ok(output)
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub(super) struct TimeClaims {
    pub(super) issued_at: u64,
    pub(super) expires_at: u64,
    pub(super) ttl: Option<u64>,
}

pub(super) fn common(
    map: &Frame<'_>,
    expected_subject: &str,
) -> Result<(Zeroizing<String>, TimeClaims), TokenStatusListError> {
    let subject = text(
        &integer_member(map, SUBJECT)?.ok_or_else(invalid)?,
        MAX_STATUS_URI_BYTES,
    )?;
    let parsed_uri = url::Url::parse(&subject);
    let valid_uri = parsed_uri.is_ok();
    if let Ok(uri) = parsed_uri {
        // Url owns a normalized identifying copy; transfer that allocation
        // into a wiping owner rather than dropping its ordinary String.
        drop(Zeroizing::new(String::from(uri)));
    }
    if subject.is_empty() || !valid_uri {
        return Err(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidUri,
        ));
    }
    if subject.as_str() != expected_subject {
        return Err(TokenStatusListError::SubjectMismatch);
    }
    let mut time = TimeClaims {
        issued_at: 0,
        expires_at: 0,
        ttl: None,
    };
    time.issued_at = unsigned(&integer_member(map, ISSUED_AT)?.ok_or_else(invalid)?)?;
    time.expires_at = unsigned(&integer_member(map, EXPIRATION)?.ok_or_else(invalid)?)?;
    time.ttl = integer_member(map, TTL)?
        .as_ref()
        .map(unsigned)
        .transpose()?;
    if time.expires_at <= time.issued_at || time.ttl == Some(0) {
        return Err(TokenStatusListError::InvalidInput(
            TokenStatusListInvalidReason::InvalidTimeClaims,
        ));
    }
    Ok((subject, time))
}
