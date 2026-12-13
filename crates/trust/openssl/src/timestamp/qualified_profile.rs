// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::ptr::NonNull;

use asn1_rs::{Any, FromDer, Oid, Sequence};
use envelopes_x509::OID_QC_STATEMENTS_EXT;
use foreign_types_shared::ForeignType;
use openssl::asn1::Asn1Object;

use super::bindings::{
    TS_ACCURACY_get_micros, TS_ACCURACY_get_millis, TS_ACCURACY_get_seconds, TS_RESP_get_tst_info,
    TS_TST_INFO_get_accuracy, TS_TST_INFO_get_ext, TS_TST_INFO_get_ext_by_OBJ,
    TS_TST_INFO_get_ext_by_critical, TS_TST_INFO_get_ordering,
};
use super::{ParsedResponse, Reason, Result};

const MAX_EXTENDED_ACCURACY_COMPONENT: u32 = 999;
const MICROS_PER_MILLI: u32 = 1_000;
const MAX_ACCURACY_MICROS: u32 = 1_000_000;
const MAX_QUALIFIED_STATEMENTS_BYTES: usize = 16 * 1024;
const QUALIFIED_TIMESTAMP_STATEMENT: Oid<'static> = asn1_rs::oid!(0.4.0 .19422 .1 .1);

pub(super) fn check(response: &ParsedResponse) -> Result<u32> {
    let extension_oid =
        Asn1Object::from_str(OID_QC_STATEMENTS_EXT).map_err(|_| Reason::BackendUnavailable)?;
    // SAFETY: response owns a live TS_RESP for the duration of this call. Its
    // TSTInfo, extensions and ASN.1 buffers remain borrowed. The native calls
    // only read these allocations, and no pointers or borrowed bytes escape.
    unsafe {
        let info = NonNull::new(TS_RESP_get_tst_info(response.0.pointer.as_ptr()))
            .ok_or(Reason::InvalidResponse)?;
        let info = info.as_ptr();
        if TS_TST_INFO_get_ordering(info) != 0 || TS_TST_INFO_get_ext_by_critical(info, 1, -1) >= 0
        {
            return Err(Reason::InvalidQualifiedProfile.into());
        }
        let index = TS_TST_INFO_get_ext_by_OBJ(info, extension_oid.as_ptr(), -1);
        if index < 0 || TS_TST_INFO_get_ext_by_OBJ(info, extension_oid.as_ptr(), index) >= 0 {
            return Err(Reason::InvalidQualifiedProfile.into());
        }
        let extension = TS_TST_INFO_get_ext(info, index);
        if extension.is_null() {
            return Err(Reason::InvalidQualifiedProfile.into());
        }
        let data = NonNull::new(openssl_sys::X509_EXTENSION_get_data(extension.cast_mut()))
            .ok_or(Reason::InvalidQualifiedProfile)?;
        let length = usize::try_from(openssl_sys::ASN1_STRING_length(data.as_ptr().cast()))
            .map_err(|_| Reason::InvalidQualifiedProfile)?;
        if !(1..=MAX_QUALIFIED_STATEMENTS_BYTES).contains(&length) {
            return Err(Reason::InvalidQualifiedProfile.into());
        }
        let bytes = openssl_sys::ASN1_STRING_get0_data(data.as_ptr().cast());
        if bytes.is_null() {
            return Err(Reason::InvalidQualifiedProfile.into());
        }
        // The native ASN.1 string owns exactly the reported initialized bytes.
        check_qualification_statement(core::slice::from_raw_parts(bytes, length))?;

        let accuracy =
            NonNull::new(TS_TST_INFO_get_accuracy(info)).ok_or(Reason::InvalidQualifiedProfile)?;
        let seconds = TS_ACCURACY_get_seconds(accuracy.as_ptr());
        let millis = TS_ACCURACY_get_millis(accuracy.as_ptr());
        let micros = TS_ACCURACY_get_micros(accuracy.as_ptr());
        // An absent component contributes zero. A present fractional component
        // must be positive and within the ASN.1 range. ASN1_INTEGER_get returns
        // a negative value for an invalid conversion and is rejected below.
        let seconds = (!seconds.is_null()).then(|| openssl_sys::ASN1_INTEGER_get(seconds));
        let millis = (!millis.is_null()).then(|| openssl_sys::ASN1_INTEGER_get(millis));
        let micros = (!micros.is_null()).then(|| openssl_sys::ASN1_INTEGER_get(micros));
        combine_accuracy(seconds, millis, micros)
    }
}

fn check_qualification_statement(der: &[u8]) -> Result<()> {
    let error = Reason::InvalidQualifiedProfile;
    let (trailing, sequence) = Sequence::from_der(der).map_err(|_| error)?;
    if !trailing.is_empty() {
        return Err(error.into());
    }
    let mut statements = sequence.content.as_ref();
    let mut qualified = false;
    while !statements.is_empty() {
        let (rest, statement) = Sequence::from_der(statements).map_err(|_| error)?;
        statements = rest;
        let (information, identifier) =
            Oid::from_der(statement.content.as_ref()).map_err(|_| error)?;
        if identifier == QUALIFIED_TIMESTAMP_STATEMENT {
            // Annex B defines this statement without statementInfo.
            if qualified || !information.is_empty() {
                return Err(error.into());
            }
            qualified = true;
        } else if !information.is_empty() {
            let (rest, _) = Any::from_der(information).map_err(|_| error)?;
            if !rest.is_empty() {
                return Err(error.into());
            }
        }
    }
    if !qualified {
        return Err(error.into());
    }
    Ok(())
}

fn combine_accuracy(
    seconds: Option<core::ffi::c_long>,
    millis: Option<core::ffi::c_long>,
    micros: Option<core::ffi::c_long>,
) -> Result<u32> {
    let error = Reason::InvalidQualifiedProfile;
    let seconds = u32::try_from(seconds.unwrap_or(0)).map_err(|_| error)?;
    let millis = fractional_accuracy(millis)?;
    let micros = fractional_accuracy(micros)?;
    let total = seconds
        .checked_mul(MAX_ACCURACY_MICROS)
        .and_then(|seconds| {
            let fraction = millis.checked_mul(MICROS_PER_MILLI)?.checked_add(micros)?;
            seconds.checked_add(fraction)
        })
        .filter(|value| (1..=MAX_ACCURACY_MICROS).contains(value))
        .ok_or(error)?;
    Ok(total)
}

fn fractional_accuracy(value: Option<core::ffi::c_long>) -> Result<u32> {
    let Some(value) = value else {
        return Ok(0);
    };
    let error = Reason::InvalidQualifiedProfile;
    let value = u32::try_from(value).map_err(|_| error)?;
    if !(1..=MAX_EXTENDED_ACCURACY_COMPONENT).contains(&value) {
        return Err(error.into());
    }
    Ok(value)
}
