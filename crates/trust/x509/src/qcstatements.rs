// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{model::QcStatements, X509Error};

use asn1_rs::{Any, Class, FromDer, Sequence, Tag};
use oid_registry::Oid;

include!("generated/qcstatements_symbols_api.rs");

include!("generated/qcstatements_operations_api.rs");

fn parse_qc_statements_impl(der: &[u8]) -> Result<QcStatements, X509Error> {
    // qcStatements ::= SEQUENCE { QCStatement, QCStatement, ... }
    let (outer_remaining, outer) = Sequence::from_der(der).map_err(|_| X509Error::ParseError)?;
    if !outer_remaining.is_empty() {
        return Err(X509Error::ParseError);
    }

    let mut statement_ids = Vec::new();
    let mut qc_types = Vec::new();

    let mut rem = outer.content.as_ref();

    while !rem.is_empty() {
        // Parse ONE QCStatement ::= SEQUENCE
        let (r, stmt_seq) = Sequence::from_der(rem).map_err(|_| X509Error::ParseError)?;
        rem = r;

        let mut inner = stmt_seq.content.as_ref();

        // statementId
        let (r2, oid_any) = Any::from_der(inner).map_err(|_| X509Error::ParseError)?;
        inner = r2;
        if oid_any.class() != Class::Universal || oid_any.tag() != Tag::Oid {
            return Err(X509Error::ParseError);
        }

        let oid: Oid = oid_any.try_into().map_err(|_| X509Error::ParseError)?;
        let oid_str = oid.to_string();
        statement_ids.push(oid_str.clone());

        // QcType is defined as one non-empty SEQUENCE containing exactly one
        // object identifier. Accepting a partial or multi-valued projection
        // would let malformed certificate input acquire usable policy facts.
        if oid_str == OID_ETSI_QCS_QC_TYPE {
            if inner.is_empty() {
                return Err(X509Error::ParseError);
            }
            let (statement_remaining, info_seq) =
                Sequence::from_der(inner).map_err(|_| X509Error::ParseError)?;
            if !statement_remaining.is_empty() {
                return Err(X509Error::ParseError);
            }

            let (type_remaining, qct_any) =
                Any::from_der(info_seq.content.as_ref()).map_err(|_| X509Error::ParseError)?;
            if !type_remaining.is_empty() {
                return Err(X509Error::ParseError);
            }
            if qct_any.class() != Class::Universal || qct_any.tag() != Tag::Oid {
                return Err(X509Error::ParseError);
            }
            let qct_oid: Oid = qct_any.try_into().map_err(|_| X509Error::ParseError)?;
            qc_types.push(qct_oid.to_string());
        } else if !inner.is_empty() {
            // Preserve the statement identifier while requiring its optional
            // statementInfo to be one complete DER value.
            let (remaining, _) = Any::from_der(inner).map_err(|_| X509Error::ParseError)?;
            if !remaining.is_empty() {
                return Err(X509Error::ParseError);
            }
        }
    }

    statement_ids.sort();
    statement_ids.dedup();
    qc_types.sort();
    qc_types.dedup();

    Ok(QcStatements {
        statement_ids,
        qc_types,
    })
}
