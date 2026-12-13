// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::model::{Dependency, ManifestFacts, Source};
use toml_edit::{DocumentMut, Item};

fn dependencies(table: Option<&Item>, kind: &str, target: Option<&str>, facts: &mut ManifestFacts) {
    let Some(table) = table.and_then(Item::as_table_like) else {
        return;
    };
    for (alias, declaration) in table.iter() {
        let field = |key: &str| {
            declaration
                .get(key)
                .and_then(Item::as_str)
                .map(str::to_owned)
        };
        facts.dependencies.push(Dependency {
            definition: declaration.to_string(),
            alias: alias.to_owned(),
            package: field("package").unwrap_or_else(|| alias.to_owned()),
            kind: kind.to_owned(),
            target: target.map(str::to_owned),
            workspace: declaration.get("workspace").and_then(Item::as_bool) == Some(true),
            path: field("path"),
        });
    }
}

pub(crate) fn inspect(file: &Source) -> Result<ManifestFacts, toml_edit::TomlError> {
    let document = file.source.parse::<DocumentMut>()?;
    let mut facts = ManifestFacts {
        path: file.path.clone(),
        name: document
            .get("package")
            .and_then(|item| item.get("name"))
            .and_then(Item::as_str)
            .map(str::to_owned),
        ..ManifestFacts::default()
    };
    for kind in ["dependencies", "dev-dependencies", "build-dependencies"] {
        dependencies(document.get(kind), kind, None, &mut facts);
    }
    dependencies(
        document
            .get("workspace")
            .and_then(|item| item.get("dependencies")),
        "workspace",
        None,
        &mut facts,
    );
    if let Some(targets) = document.get("target").and_then(Item::as_table_like) {
        for (target, declaration) in targets.iter() {
            for kind in ["dependencies", "dev-dependencies", "build-dependencies"] {
                dependencies(declaration.get(kind), kind, Some(target), &mut facts);
            }
        }
    }
    Ok(facts)
}
