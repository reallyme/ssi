// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Input {
    pub(crate) rust: Vec<Source>,
    pub(crate) manifests: Vec<Source>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Source {
    pub(crate) path: String,
    pub(crate) source: String,
}

#[derive(Default, Serialize)]
pub(crate) struct Output {
    pub(crate) rust: Vec<RustFacts>,
    pub(crate) manifests: Vec<ManifestFacts>,
}

#[derive(Default, Serialize)]
pub(crate) struct RustFacts {
    pub(crate) path: String,
    pub(crate) uses: Vec<UseFact>,
    pub(crate) paths: Vec<PathFact>,
    pub(crate) observations: Vec<Observation>,
}

#[derive(Serialize)]
pub(crate) struct UseFact {
    pub(crate) local: String,
    pub(crate) path: Vec<String>,
    pub(crate) scope: String,
}

#[derive(Serialize)]
pub(crate) struct PathFact {
    pub(crate) segments: Vec<String>,
    pub(crate) line: usize,
    pub(crate) symbol: String,
    pub(crate) test_only: bool,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Rule {
    LocalEnum,
    LocalType,
    PublicError,
    PublicSerializedRecord,
    ErrorMapping,
    MacroDefinition,
    Include,
    Module,
    JsonMacro,
    JsonFraming,
    SerdeModel,
    SerdeAdapter,
    JsonBuilder,
    JsonSerializer,
    JwsFraming,
    LocalErrorCatchAll,
    UpstreamErrorErasure,
}

#[derive(Serialize)]
pub(crate) struct Observation {
    pub(crate) rule: Rule,
    pub(crate) symbol: String,
    pub(crate) line: usize,
    pub(crate) test_only: bool,
    pub(crate) tokens: String,
    pub(crate) detail: Vec<String>,
}

#[derive(Default, Serialize)]
pub(crate) struct ManifestFacts {
    pub(crate) path: String,
    pub(crate) name: Option<String>,
    pub(crate) dependencies: Vec<Dependency>,
}

#[derive(Serialize)]
pub(crate) struct Dependency {
    pub(crate) definition: String,
    pub(crate) alias: String,
    pub(crate) package: String,
    pub(crate) kind: String,
    pub(crate) target: Option<String>,
    pub(crate) workspace: bool,
    pub(crate) path: Option<String>,
}
