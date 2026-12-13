// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Crate-root passport issuer profile contract without crypto features.

use buffa::Enumeration;
use reallyme_mdoc as ssi_mdoc;
use reallyme_ssi_proto::generated::proto::identity::credential::v1::MdocPassportIssuerProfile;

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn crate_root_exports_the_schema_owned_profile() {
    let profiles: [MdocPassportIssuerProfile; 5] = [
        ssi_mdoc::MdocPassportIssuerProfile::Unspecified,
        ssi_mdoc::MdocPassportIssuerProfile::Es256,
        ssi_mdoc::MdocPassportIssuerProfile::MlDsa87,
        ssi_mdoc::MdocPassportIssuerProfile::MlDsa44,
        ssi_mdoc::MdocPassportIssuerProfile::MlDsa65,
    ];
    assert_eq!(profiles.map(|profile| profile.to_i32()), [0, 1, 2, 3, 4]);
}
