// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

mod syntax;

use proc_macro2::Span;
use quote::ToTokens;
use syn::visit::{self, Visit};
use syn::{spanned::Spanned, Attribute, Expr, Item, Path, UseTree};

use crate::model::{Observation, PathFact, Rule, RustFacts, UseFact};

const MAX_FILE_FACT_BYTES: usize = 8_388_608;
const MAX_FILE_REFERENCES: usize = 32_768;

#[derive(Debug, thiserror::Error)]
pub(crate) enum InspectionErrorReason {
    #[error("invalid syntax")]
    InvalidSyntax,
    #[error("syntax fact limit")]
    FactLimit,
}

pub(crate) fn inspect(path: &str, source: &str) -> Result<RustFacts, InspectionErrorReason> {
    let file = syn::parse_file(source).map_err(|_| InspectionErrorReason::InvalidSyntax)?;
    let test_only = syntax::test_only(&file.attrs)
        || path.contains("/tests/")
        || path.contains("/examples/")
        || path.contains("/benches/");
    let mut inspector = Inspector {
        facts: RustFacts {
            path: path.to_owned(),
            ..RustFacts::default()
        },
        symbol: Vec::new(),
        tokens: vec![file.to_token_stream().to_string()],
        test_only,
        mapping: None,
        token_bytes: 0,
        over_budget: false,
    };
    inspector.visit_file(&file);
    if inspector.over_budget || inspector.facts.paths.len() > MAX_FILE_REFERENCES {
        return Err(InspectionErrorReason::FactLimit);
    }
    Ok(inspector.facts)
}

struct Inspector {
    facts: RustFacts,
    symbol: Vec<String>,
    tokens: Vec<String>,
    test_only: bool,
    mapping: Option<String>,
    token_bytes: usize,
    over_budget: bool,
}

impl Inspector {
    fn path_fact(&mut self, segments: Vec<String>, span: Span) {
        let bytes = self
            .symbol
            .iter()
            .chain(segments.iter())
            .try_fold(0usize, |total, part| {
                total
                    .checked_add(part.len())
                    .and_then(|size| size.checked_add(2))
            });
        let Some(size) = bytes
            .and_then(|size| self.token_bytes.checked_add(size))
            .filter(|size| *size <= MAX_FILE_FACT_BYTES)
        else {
            self.over_budget = true;
            return;
        };
        self.token_bytes = size;
        let Ok(line) = u32::try_from(span.start().line) else {
            self.over_budget = true;
            return;
        };
        self.facts.paths.push(PathFact {
            segments,
            line,
            symbol: self.symbol.join("::"),
            test_only: self.test_only,
        });
    }

    fn use_fact(&mut self, local: String, path: Vec<String>, span: Span) {
        self.path_fact(path.clone(), span);
        if self.over_budget {
            return;
        }
        self.facts.uses.push(UseFact {
            local,
            path,
            scope: self.symbol.join("::"),
        });
    }

    fn observation(&mut self, rule: Rule, span: Span, detail: Vec<String>) {
        let tokens = self.tokens.last().map_or("", String::as_str);
        let Some(size) = self
            .token_bytes
            .checked_add(tokens.len())
            .filter(|size| *size <= MAX_FILE_FACT_BYTES)
        else {
            self.over_budget = true;
            return;
        };
        self.token_bytes = size;
        let Ok(line) = u32::try_from(span.start().line) else {
            self.over_budget = true;
            return;
        };
        self.facts.observations.push(Observation {
            rule: rule.into(),
            symbol: self.symbol.join("::"),
            line,
            test_only: self.test_only,
            tokens: tokens.to_owned(),
            detail,
        });
    }

    fn enter(
        &mut self,
        name: String,
        attrs: &[Attribute],
        tokens: String,
        visit: impl FnOnce(&mut Self),
    ) {
        let previous = self.test_only;
        self.test_only |= syntax::test_only(attrs);
        self.symbol.push(name);
        self.tokens.push(tokens);
        visit(self);
        self.tokens.pop();
        self.symbol.pop();
        self.test_only = previous;
    }

    fn serde_model(&mut self, attrs: &[Attribute], span: Span) {
        let derives = syntax::derives(attrs);
        if !derives.is_empty() {
            self.observation(Rule::SerdeModel, span, derives);
        }
    }

    fn use_tree(&mut self, prefix: &[String], tree: &UseTree) {
        match tree {
            UseTree::Path(path) => {
                let mut prefix = prefix.to_vec();
                prefix.push(path.ident.to_string());
                self.use_tree(&prefix, &path.tree);
            }
            UseTree::Name(name) => {
                let mut path = prefix.to_vec();
                if name.ident != "self" {
                    path.push(name.ident.to_string());
                }
                if let Some(local) = path.last().cloned() {
                    self.use_fact(local, path, name.span());
                }
            }
            UseTree::Rename(rename) => {
                let mut path = prefix.to_vec();
                if rename.ident != "self" {
                    path.push(rename.ident.to_string());
                }
                self.use_fact(rename.rename.to_string(), path, rename.span());
            }
            UseTree::Group(group) => {
                for item in &group.items {
                    self.use_tree(prefix, item);
                }
            }
            UseTree::Glob(glob) => self.path_fact(prefix.to_vec(), glob.span()),
        }
    }
}

impl<'ast> Visit<'ast> for Inspector {
    fn visit_item(&mut self, item: &'ast Item) {
        match item {
            Item::Struct(item) => self.enter(
                item.ident.to_string(),
                &item.attrs,
                item.to_token_stream().to_string(),
                |this| {
                    this.observation(Rule::LocalType, item.span(), Vec::new());
                    if matches!(item.vis, syn::Visibility::Public(_)) {
                        this.observation(
                            Rule::PublicError,
                            item.span(),
                            syntax::derives(&item.attrs),
                        );
                        if matches!(item.fields, syn::Fields::Named(_)) {
                            this.observation(
                                Rule::PublicSerializedRecord,
                                item.span(),
                                syntax::derives(&item.attrs),
                            );
                        }
                    }
                    this.serde_model(&item.attrs, item.span());
                    visit::visit_item_struct(this, item);
                },
            ),
            Item::Enum(item) => self.enter(
                item.ident.to_string(),
                &item.attrs,
                item.to_token_stream().to_string(),
                |this| {
                    this.serde_model(&item.attrs, item.span());
                    if matches!(item.vis, syn::Visibility::Public(_)) {
                        this.observation(
                            Rule::PublicError,
                            item.span(),
                            syntax::derives(&item.attrs),
                        );
                    }
                    this.observation(
                        Rule::LocalEnum,
                        item.span(),
                        item.variants
                            .iter()
                            .map(|value| value.ident.to_string())
                            .collect(),
                    );
                    visit::visit_item_enum(this, item);
                },
            ),
            Item::Fn(item) => self.enter(
                item.sig.ident.to_string(),
                &item.attrs,
                item.to_token_stream().to_string(),
                |this| visit::visit_item_fn(this, item),
            ),
            Item::Macro(item) if item.mac.path.is_ident("macro_rules") => self.enter(
                item.ident
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default(),
                &item.attrs,
                item.to_token_stream().to_string(),
                |this| {
                    // Expanding arbitrary procedural macros would execute build
                    // code. Definitions instead require an exact review record;
                    // their token fingerprint covers all generated declarations.
                    this.observation(Rule::MacroDefinition, item.span(), Vec::new());
                    visit::visit_item_macro(this, item);
                },
            ),
            Item::Mod(item) => self.enter(
                item.ident.to_string(),
                &item.attrs,
                item.to_token_stream().to_string(),
                |this| {
                    if item.content.is_none() {
                        let path = item.attrs.iter().find_map(|attribute| {
                            if !attribute.path().is_ident("path") {
                                return None;
                            }
                            let syn::Meta::NameValue(value) = &attribute.meta else {
                                return None;
                            };
                            let Expr::Lit(value) = &value.value else {
                                return None;
                            };
                            let syn::Lit::Str(value) = &value.lit else {
                                return None;
                            };
                            Some(value.value())
                        });
                        this.observation(
                            Rule::Module,
                            item.span(),
                            vec![item.ident.to_string(), path.unwrap_or_default()],
                        );
                    }
                    visit::visit_item_mod(this, item);
                },
            ),
            Item::Impl(item) => {
                let name = item.self_ty.to_token_stream().to_string();
                let previous = self.mapping.clone();
                self.mapping = syntax::mapping_source(item);
                self.enter(
                    name,
                    &item.attrs,
                    item.to_token_stream().to_string(),
                    |this| {
                        if let Some(mapping) = this.mapping.clone() {
                            this.observation(Rule::ErrorMapping, item.span(), vec![mapping]);
                        }
                        if let Some((path, _)) = &item.trait_ {
                            this.observation(
                                Rule::SerdeAdapter,
                                item.span(),
                                vec![syntax::path(path)],
                            );
                        }
                        visit::visit_item_impl(this, item);
                    },
                );
                self.mapping = previous;
            }
            _ => visit::visit_item(self, item),
        }
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.enter(
            item.sig.ident.to_string(),
            &item.attrs,
            item.to_token_stream().to_string(),
            |this| visit::visit_impl_item_fn(this, item),
        );
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        self.use_tree(&[], &item.tree);
    }

    fn visit_item_extern_crate(&mut self, item: &'ast syn::ItemExternCrate) {
        let path = vec![item.ident.to_string()];
        let local = item
            .rename
            .as_ref()
            .map_or_else(|| item.ident.to_string(), |(_, name)| name.to_string());
        self.use_fact(local, path, item.span());
    }

    fn visit_path(&mut self, path: &'ast Path) {
        self.path_fact(
            path.segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect(),
            path.span(),
        );
        visit::visit_path(self, path);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let Expr::Path(path) = call.func.as_ref() {
            let text = syntax::path(&path.path);
            if [
                "Object",
                "new",
                "default",
                "with_capacity",
                "from_iter",
                "from",
            ]
            .iter()
            .any(|name| {
                path.path
                    .segments
                    .last()
                    .is_some_and(|segment| segment.ident == *name)
            }) {
                self.observation(Rule::JsonBuilder, call.span(), vec![text.clone()]);
            }
            if path.path.segments.last().is_some_and(|segment| {
                [
                    "to_value",
                    "to_vec",
                    "to_vec_pretty",
                    "to_string",
                    "to_string_pretty",
                    "to_writer",
                    "to_writer_pretty",
                ]
                .iter()
                .any(|name| segment.ident == *name)
            }) {
                self.observation(Rule::JsonSerializer, call.span(), vec![text]);
            }
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if let Some(origin) = syntax::erased_error_origin(call) {
            self.observation(Rule::UpstreamErrorErasure, call.span(), vec![origin]);
        }
        let name = call.method.to_string();
        if [
            "serialize_map",
            "serialize_struct",
            "serialize_struct_variant",
        ]
        .contains(&name.as_str())
        {
            self.observation(
                Rule::JsonBuilder,
                call.span(),
                vec![format!("@method::{name}")],
            );
        }
        // A guarded map or a map passed by a caller bypasses constructor
        // checks. Fixed member names still establish a wire contract.
        if matches!(
            name.as_str(),
            "insert" | "serialize_entry" | "serialize_field"
        ) && call.args.len() >= 2
            && call.args.first().is_some_and(literal_member)
        {
            self.observation(
                Rule::JsonBuilder,
                call.span(),
                vec![format!("@method::{name}")],
            );
        }
        if syntax::jws_method(call, &self.symbol) {
            self.observation(Rule::JwsFraming, call.span(), vec![name]);
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_macro(&mut self, value: &'ast syn::Macro) {
        let path = syntax::path(&value.path);
        // Macro bodies contain valid Rust token trees even when they are not
        // expressions. Inspect paths there too; string/comment text is absent.
        for segments in syntax::token_paths(value.tokens.clone()) {
            self.path_fact(segments, value.span());
        }
        self.observation(Rule::JsonMacro, value.span(), vec![path.clone()]);
        if syntax::json_format(value) {
            self.observation(Rule::JsonFraming, value.span(), vec![path.clone()]);
        }
        if syntax::jws_format(value) {
            self.observation(Rule::JwsFraming, value.span(), vec![path]);
        }
        if value.path.is_ident("include") {
            if let Ok(literal) = syn::parse2::<syn::LitStr>(value.tokens.clone()) {
                self.observation(Rule::Include, value.span(), vec![literal.value()]);
            }
        }
        visit::visit_macro(self, value);
    }

    fn visit_expr_match(&mut self, value: &'ast syn::ExprMatch) {
        if let Some(source) = self.mapping.clone() {
            if value.arms.iter().any(|arm| syntax::catch_all(&arm.pat)) {
                self.observation(Rule::LocalErrorCatchAll, value.span(), vec![source]);
            }
        }
        visit::visit_expr_match(self, value);
    }
}

fn literal_member(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Lit(value) => matches!(value.lit, syn::Lit::Str(_)),
        syn::Expr::Reference(value) => literal_member(&value.expr),
        syn::Expr::Paren(value) => literal_member(&value.expr),
        syn::Expr::MethodCall(value) => literal_member(&value.receiver),
        syn::Expr::Call(value) if value.args.len() == 1 => {
            value.args.first().is_some_and(literal_member)
        }
        _ => false,
    }
}
