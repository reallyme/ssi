// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{EncodedValue, GeneralNameProjection};

include!("generated/describe_access_models_api.rs");

include!("generated/describe_access_methods_api.rs");

impl AccessDescriptionProjection<'_> {
    fn encoded_impl(&self) -> &EncodedValue<'_> {
        &self.encoded
    }

    fn access_method_impl(&self) -> &EncodedValue<'_> {
        &self.method
    }

    fn access_location_impl(&self) -> &GeneralNameProjection<'_> {
        &self.location
    }
}

impl AuthorityInformationAccessProjection<'_> {
    fn encoded_impl(&self) -> &EncodedValue<'_> {
        &self.encoded
    }

    fn critical_impl(&self) -> bool {
        self.critical
    }

    fn access_descriptions_impl(&self) -> &[AccessDescriptionProjection<'_>] {
        &self.descriptions
    }
}
