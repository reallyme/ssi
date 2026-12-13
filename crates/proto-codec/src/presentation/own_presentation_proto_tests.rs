// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{pb, zeroize_presentation_proto, SensitivePresentationProto};
use zeroize::Zeroize;

#[test]
fn clearing_a_presentation_drops_all_nested_material() {
    let mut owner = SensitivePresentationProto::new(pb::Presentation::default().with_kind(
        pb::__buffa::oneof::presentation::Kind::SdJwtVc(Box::new(pb::SdJwtVcPresentation {
            sd_jwt: "sensitive-sd-jwt".into(),
            disclosures: ["sensitive-disclosure".into()].into_iter().collect(),
            kb_jwt: Some("sensitive-kb-jwt".into()),
            vct: Some("sensitive-vct".into()),
            envelope_hash: Some(vec![5_u8; 32].into()),
        })),
    ));

    owner.zeroize();
    assert!(owner.is_cleared());
    assert_eq!(owner.as_proto(), &pb::Presentation::default());
    zeroize_presentation_proto(owner.as_proto_mut());
    assert!(owner.is_cleared());
}
