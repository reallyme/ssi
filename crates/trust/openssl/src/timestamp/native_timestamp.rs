// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(unsafe_code)]

use core::ffi::{c_int, c_long};
use core::ptr::{null, null_mut, NonNull};

use foreign_types_shared::{ForeignType, ForeignTypeRef};
use openssl::asn1::Asn1IntegerRef;
use openssl::hash::MessageDigest;
use openssl::pkcs7::{Pkcs7Flags, Pkcs7Ref};
use openssl::stack::{Stack, StackRef};
use openssl::x509::store::{X509Store, X509StoreBuilder};
use openssl::x509::{X509CrlRef, X509};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use super::{generation_time::parse_generation_time, Reason, Result};

#[path = "openssl_bindings.rs"]
#[allow(non_camel_case_types, non_snake_case)]
mod bindings;
use bindings::{
    d2i_TS_REQ, d2i_TS_RESP, i2d_TS_REQ, i2d_TS_RESP, TS_MSG_IMPRINT_get_algo,
    TS_MSG_IMPRINT_get_msg, TS_REQ_free, TS_REQ_get_cert_req, TS_REQ_get_msg_imprint,
    TS_REQ_get_nonce, TS_REQ_get_policy_id, TS_REQ_get_version, TS_REQ_to_TS_VERIFY_CTX,
    TS_RESP_free, TS_RESP_get_token, TS_RESP_get_tst_info, TS_RESP_verify_response,
    TS_TST_INFO_get_time, TS_VERIFY_CTX_add_flags, TS_VERIFY_CTX_free, TS_VERIFY_CTX_set_store,
    X509_STORE_add_crl, TS_REQ, TS_RESP, TS_VFY_SIGNATURE, TS_VFY_SIGNER,
};

#[path = "qualified_profile.rs"]
mod qualified_profile;

const REQUEST_VERSION: c_long = 1;
const MAX_NONCE_BITS: i32 = 128;
const MAX_NATIVE_GENERATION_TIME_BYTES: usize = 25;

type NativeDecode<T> = unsafe extern "C" fn(*mut *mut T, *mut *const u8, c_long) -> *mut T;
type NativeEncode<T> = unsafe extern "C" fn(*const T, *mut *mut u8) -> c_int;
type NativeFree<T> = unsafe extern "C" fn(*mut T);

struct NativeOwner<T> {
    pointer: NonNull<T>,
    free: NativeFree<T>,
}

impl<T> NativeOwner<T> {
    fn new(pointer: *mut T, free: NativeFree<T>, reason: Reason) -> Result<Self> {
        let pointer = NonNull::new(pointer).ok_or_else(|| native_failure(reason))?;
        Ok(Self { pointer, free })
    }
}

impl<T> Drop for NativeOwner<T> {
    fn drop(&mut self) {
        // SAFETY: pointer is the unique native allocation acquired for this
        // owner and was never transferred. Free receives the matching ABI type.
        unsafe { (self.free)(self.pointer.as_ptr()) };
    }
}

include!("generated/native_timestamp_contracts_api.rs");

impl ParsedRequest {
    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        let owner = decode_der(
            bytes,
            d2i_TS_REQ,
            i2d_TS_REQ,
            TS_REQ_free,
            Reason::InvalidRequest,
        )?;
        let request = Self(owner);
        request.check_profile()?;
        Ok(request)
    }

    pub(super) fn matches_sha256(&self, expected: &[u8; 32]) -> Result<bool> {
        // SAFETY: the algorithm and octet string are borrowed from the
        // live request. Check the string length and pointer before reading.
        unsafe {
            let imprint = NonNull::new(TS_REQ_get_msg_imprint(self.0.pointer.as_ptr()))
                .ok_or(Reason::InvalidRequest)?;
            let algorithm = NonNull::new(TS_MSG_IMPRINT_get_algo(imprint.as_ptr()))
                .ok_or(Reason::InvalidRequest)?;
            if sha2_algorithm(algorithm)? != MessageDigest::sha256() {
                return Ok(false);
            }
            let digest = NonNull::new(TS_MSG_IMPRINT_get_msg(imprint.as_ptr()))
                .ok_or(Reason::InvalidRequest)?;
            let raw_len = openssl_sys::ASN1_STRING_length(digest.as_ptr().cast());
            let len = usize::try_from(raw_len).map_err(|_| Reason::InvalidRequest)?;
            let data = openssl_sys::ASN1_STRING_get0_data(digest.as_ptr().cast());
            if len != expected.len() || data.is_null() {
                return Err(Reason::InvalidRequest.into());
            }
            Ok(openssl::memcmp::eq(
                core::slice::from_raw_parts(data, len),
                expected,
            ))
        }
    }

    fn check_profile(&self) -> Result<()> {
        let request = self.0.pointer.as_ptr();
        // SAFETY: request is non-null and owned by self for the duration of
        // this read. Returned pointers remain borrowed from that allocation.
        unsafe {
            if TS_REQ_get_version(request) != REQUEST_VERSION
                || TS_REQ_get_cert_req(request) == 0
                || TS_REQ_get_policy_id(request).is_null()
            {
                return Err(native_failure(Reason::InvalidRequest));
            }
            let nonce = NonNull::new(TS_REQ_get_nonce(request).cast_mut())
                .ok_or_else(|| native_failure(Reason::InvalidRequest))?;
            let nonce = Asn1IntegerRef::from_ptr(nonce.as_ptr())
                .to_bn()
                .map_err(|_| Reason::InvalidRequest)?;
            if nonce.is_negative() || !(1..=MAX_NONCE_BITS).contains(&nonce.num_bits()) {
                return Err(Reason::InvalidRequest.into());
            }
            let imprint = NonNull::new(TS_REQ_get_msg_imprint(request))
                .ok_or_else(|| native_failure(Reason::InvalidRequest))?;
            let algorithm = NonNull::new(TS_MSG_IMPRINT_get_algo(imprint.as_ptr()))
                .ok_or_else(|| native_failure(Reason::InvalidRequest))?;
            let digest = NonNull::new(TS_MSG_IMPRINT_get_msg(imprint.as_ptr()))
                .ok_or_else(|| native_failure(Reason::InvalidRequest))?;
            let digest_length = c_int::try_from(sha2_algorithm(algorithm)?.size())
                .map_err(|_| Reason::InvalidRequest)?;
            if openssl_sys::ASN1_STRING_length(digest.as_ptr().cast()) != digest_length {
                return Err(Reason::InvalidRequest.into());
            }
        }
        Ok(())
    }
}

impl ParsedResponse {
    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        decode_der(
            bytes,
            d2i_TS_RESP,
            i2d_TS_RESP,
            TS_RESP_free,
            Reason::InvalidResponse,
        )
        .map(Self)
    }

    pub(super) fn generation_time(&self) -> Result<OffsetDateTime> {
        // SAFETY: self exclusively owns the live TS_RESP. The returned info,
        // time, and byte pointers are borrowed until self is dropped.
        unsafe {
            let info = NonNull::new(TS_RESP_get_tst_info(self.0.pointer.as_ptr()))
                .ok_or_else(|| native_failure(Reason::InvalidResponse))?;
            let time = TS_TST_INFO_get_time(info.as_ptr());
            if time.is_null() {
                return Err(Reason::InvalidGenerationTime.into());
            }
            let length = usize::try_from(openssl_sys::ASN1_STRING_length(time.cast()))
                .map_err(|_| Reason::InvalidGenerationTime)?;
            if !(1..=MAX_NATIVE_GENERATION_TIME_BYTES).contains(&length) {
                return Err(Reason::InvalidGenerationTime.into());
            }
            let bytes = openssl_sys::ASN1_STRING_get0_data(time.cast());
            if bytes.is_null() {
                return Err(Reason::InvalidGenerationTime.into());
            }
            // The ASN.1 string owns at least the reported initialized bytes.
            parse_generation_time(core::slice::from_raw_parts(bytes, length))
        }
    }

    pub(super) fn embedded_certificates(&self) -> Result<&StackRef<X509>> {
        // SAFETY: the token and its certificate stack remain owned by the
        // live ParsedResponse. The returned borrow cannot outlive self.
        let token = unsafe {
            let token = NonNull::new(TS_RESP_get_token(self.0.pointer.as_ptr()))
                .ok_or(Reason::InvalidResponse)?;
            Pkcs7Ref::from_ptr(token.as_ptr())
        };
        token
            .signed()
            .and_then(|signed| signed.certificates())
            .ok_or_else(|| Reason::InvalidResponse.into())
    }

    pub(super) fn qualified_accuracy_micros(&self) -> Result<u32> {
        qualified_profile::check(self)
    }

    pub(super) fn verify(
        &self,
        request: &ParsedRequest,
        roots: X509Store,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let response = self.0.pointer.as_ptr();
        let signature_flags = c_int::try_from(TS_VFY_SIGNATURE | TS_VFY_SIGNER)
            .map_err(|_| Reason::BackendUnavailable)?;
        // SAFETY: request and response are owned live OpenSSL objects with
        // exactly decoded and checked contents. All retained native data are
        // owned by this verification context or response. No pointers escape.
        unsafe {
            let token = NonNull::new(TS_RESP_get_token(response))
                .ok_or_else(|| native_failure(Reason::InvalidResponse))?;
            check_signer_digest(token)?;
            let context = NativeOwner::new(
                TS_REQ_to_TS_VERIFY_CTX(request.0.pointer.as_ptr(), null_mut()),
                TS_VERIFY_CTX_free,
                Reason::BackendUnavailable,
            )?;
            let context_ptr = context.pointer.as_ptr();
            if TS_VERIFY_CTX_add_flags(context_ptr, signature_flags) & signature_flags
                != signature_flags
            {
                return Err(native_failure(Reason::BackendUnavailable));
            }
            // The context assumes ownership of the configured store. Its
            // destructor drops the store on every success and failure path.
            TS_VERIFY_CTX_set_store(context_ptr, roots.as_ptr());
            core::mem::forget(roots);
            if TS_RESP_verify_response(context_ptr, response) != 1 {
                return Err(native_failure(Reason::VerificationFailed));
            }
            let no_external_certificates =
                Stack::<X509>::new().map_err(|_| Reason::BackendUnavailable)?;
            let signers = Pkcs7Ref::from_ptr(token.as_ptr())
                .signers(&no_external_certificates, Pkcs7Flags::empty())
                .map_err(|_| Reason::VerificationFailed)?;
            // The same OpenSSL signer lookup was just authenticated with no
            // untrusted external certificates and exactly one signer.
            if signers.len() != 1 {
                return Err(Reason::VerificationFailed.into());
            }
            let signer = signers.get(0).ok_or(Reason::VerificationFailed)?;
            signer
                .to_der()
                .map(Zeroizing::new)
                .map_err(|_| Reason::VerificationFailed.into())
        }
    }
}

pub(super) fn add_complete_crl(builder: &mut X509StoreBuilder, crl: &X509CrlRef) -> Result<()> {
    // SAFETY: both references own live OpenSSL allocations for the call.
    // OpenSSL increments the CRL reference count when insertion succeeds.
    // Delta CRLs are excluded because they do not attest complete status.
    unsafe {
        if openssl_sys::X509_CRL_get_ext_by_NID(crl.as_ptr(), openssl_sys::NID_delta_crl, -1) >= 0
            || X509_STORE_add_crl(builder.as_ptr(), crl.as_ptr()) != 1
        {
            return Err(native_failure(Reason::InvalidRevocationList));
        }
    }
    Ok(())
}

fn check_signer_digest(token: NonNull<openssl_sys::PKCS7>) -> Result<()> {
    // SAFETY: token is exclusively owned by the calling ParsedResponse and
    // alive for this call. Signer infos and algorithm identifiers borrowed
    // through OpenSSL remain valid until that response is dropped.
    unsafe {
        let signers = openssl_sys::PKCS7_get_signer_info(token.as_ptr());
        if signers.is_null() || openssl_sys::OPENSSL_sk_num(signers.cast()) != 1 {
            return Err(native_failure(Reason::InvalidResponse));
        }
        let signer = openssl_sys::OPENSSL_sk_value(signers.cast(), 0)
            .cast::<openssl_sys::PKCS7_SIGNER_INFO>();
        if signer.is_null() {
            return Err(Reason::InvalidResponse.into());
        }
        let mut digest = null_mut();
        openssl_sys::PKCS7_SIGNER_INFO_get0_algs(signer, null_mut(), &mut digest, null_mut());
        let digest = NonNull::new(digest).ok_or(Reason::InvalidResponse)?;
        sha2_algorithm(digest).map_err(|_| Reason::InvalidResponse)?;
    }
    Ok(())
}

fn sha2_algorithm(algorithm: NonNull<openssl_sys::X509_ALGOR>) -> Result<MessageDigest> {
    let mut oid = null();
    // SAFETY: callers pass an algorithm borrowed from a live request or
    // response. get0 initializes the local OID pointer without taking ownership.
    unsafe {
        openssl_sys::X509_ALGOR_get0(&mut oid, null_mut(), null_mut(), algorithm.as_ptr());
        if oid.is_null() {
            return Err(Reason::InvalidRequest.into());
        }
        match openssl_sys::OBJ_obj2nid(oid) {
            openssl_sys::NID_sha256 => Ok(MessageDigest::sha256()),
            openssl_sys::NID_sha384 => Ok(MessageDigest::sha384()),
            openssl_sys::NID_sha512 => Ok(MessageDigest::sha512()),
            _ => Err(Reason::InvalidRequest.into()),
        }
    }
}

fn decode_der<T>(
    bytes: &[u8],
    read: NativeDecode<T>,
    write: NativeEncode<T>,
    free: NativeFree<T>,
    invalid: Reason,
) -> Result<NativeOwner<T>> {
    if bytes.is_empty() {
        return Err(invalid.into());
    }
    let length = c_long::try_from(bytes.len()).map_err(|_| Reason::ResourceLimit)?;
    let mut input = bytes.as_ptr();
    // SAFETY: input points to the complete borrowed byte slice of length
    // length. read/encode/free are matching OpenSSL entry points for T.
    let owner = NativeOwner::new(
        unsafe { read(null_mut(), &mut input, length) },
        free,
        invalid,
    )?;
    if input != bytes.as_ptr().wrapping_add(bytes.len()) {
        return Err(invalid.into());
    }
    // SAFETY: null output requests the encoded length without writing.
    let encoded_length = unsafe { write(owner.pointer.as_ptr(), null_mut()) };
    let encoded_length = usize::try_from(encoded_length).map_err(|_| native_failure(invalid))?;
    if encoded_length != bytes.len() {
        return Err(invalid.into());
    }
    let mut encoded = Zeroizing::new(Vec::new());
    let count = encoded_length;
    encoded.try_reserve_exact(count).map_err(|_| invalid)?;
    encoded.resize(count, 0);
    let mut output = encoded.as_mut_ptr();
    // SAFETY: the native object is unchanged. The output buffer has the exact
    // previously reported length and remains uniquely borrowed for this call.
    let written = unsafe { write(owner.pointer.as_ptr(), &mut output) };
    if usize::try_from(written).ok() != Some(encoded_length)
        || output != encoded.as_mut_ptr().wrapping_add(encoded_length)
        || encoded.as_slice() != bytes
    {
        return Err(native_failure(invalid));
    }
    Ok(owner)
}

fn native_failure(reason: Reason) -> super::TimestampResponseError {
    // SAFETY: OpenSSL's error queue is thread-local and carries no caller
    // pointers. Discard it instead of exporting backend diagnostics.
    unsafe { openssl_sys::ERR_clear_error() };
    reason.into()
}
