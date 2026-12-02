// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens;
use syn::parse::Parser;
use syn::{punctuated::Punctuated, Attribute, Expr, Meta, Token};

pub(super) fn path(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

pub(super) fn derives(attributes: &[Attribute]) -> Vec<String> {
    let mut result = Vec::new();
    for attribute in attributes {
        derive_meta(&attribute.meta, &mut result);
    }
    result
}

fn derive_meta(meta: &Meta, result: &mut Vec<String>) {
    let Meta::List(list) = meta else {
        return;
    };
    if list.path.is_ident("derive") {
        if let Ok(paths) =
            list.parse_args_with(Punctuated::<syn::Path, Token![,]>::parse_terminated)
        {
            result.extend(paths.iter().map(path));
        }
    } else if list.path.is_ident("cfg_attr") {
        if let Ok(metas) = list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated) {
            if metas
                .first()
                .is_some_and(|condition| production(condition) == Some(false))
            {
                return;
            }
            for child in metas.iter().skip(1) {
                derive_meta(child, result);
            }
        }
    }
}

// Three-valued evaluation asks whether a cfg can be enabled in production.
// In particular any(test, feature = "runtime") must never hide runtime code.
fn production(meta: &Meta) -> Option<bool> {
    match meta {
        Meta::Path(path) if path.is_ident("test") || path.is_ident("kani") => Some(false),
        Meta::List(list) => {
            let children = list
                .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                .ok()?;
            let values: Vec<_> = children.iter().map(production).collect();
            if list.path.is_ident("all") {
                if values.contains(&Some(false)) {
                    Some(false)
                } else if values.iter().all(|value| *value == Some(true)) {
                    Some(true)
                } else {
                    None
                }
            } else if list.path.is_ident("any") {
                if values.contains(&Some(true)) {
                    Some(true)
                } else if values.iter().all(|value| *value == Some(false)) {
                    Some(false)
                } else {
                    None
                }
            } else if list.path.is_ident("not") && values.len() == 1 {
                values.first().copied().flatten().map(|value| !value)
            } else {
                None
            }
        }
        _ => None,
    }
}

pub(super) fn test_only(attributes: &[Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        if attribute.path().is_ident("test") {
            return true;
        }
        attribute.path().is_ident("cfg")
            && attribute
                .parse_args::<Meta>()
                .is_ok_and(|meta| production(&meta) == Some(false))
    })
}

pub(super) fn mapping_source(item: &syn::ItemImpl) -> Option<String> {
    let (trait_path, _) = item.trait_.as_ref()?;
    let segment = trait_path.segments.last()?;
    let syn::PathArguments::AngleBracketed(arguments) = &segment.arguments else {
        return None;
    };
    let Some(syn::GenericArgument::Type(source)) = arguments.args.first() else {
        return None;
    };
    let source = match source {
        syn::Type::Reference(reference) => reference.elem.as_ref(),
        other => other,
    };
    let syn::Type::Path(source) = source else {
        return None;
    };
    let syn::Type::Path(target) = item.self_ty.as_ref() else {
        return None;
    };
    // Keep aliases in the fact: the policy resolver determines the actual
    // target and source ownership using the crate's imports and declarations.
    Some(format!(
        "{}|{}|{}",
        path(&source.path),
        path(&target.path),
        path(trait_path)
    ))
}

fn separator(expression: &Expr) -> bool {
    matches!(expression, Expr::Lit(value) if matches!(&value.lit, syn::Lit::Char(value) if value.value() == '.') || matches!(&value.lit, syn::Lit::Str(value) if value.value() == "."))
}

pub(super) fn jws_method(call: &syn::ExprMethodCall, symbols: &[String]) -> bool {
    let name = call.method.to_string();
    if name == "join" {
        return call.args.first().is_some_and(separator);
    }
    if ![
        "split",
        "splitn",
        "rsplit",
        "rsplitn",
        "split_once",
        "rsplit_once",
        "push",
        "push_str",
    ]
    .contains(&name.as_str())
        || !call.args.iter().any(separator)
    {
        return false;
    }
    let context =
        format!("{} {}", symbols.join("::"), call.receiver.to_token_stream()).to_lowercase();
    ["jwt", "jws", "compact", "signing_input"]
        .iter()
        .any(|value| context.contains(value))
}

pub(super) fn jws_format(value: &syn::Macro) -> bool {
    let Ok(arguments) =
        Punctuated::<Expr, Token![,]>::parse_terminated.parse2(value.tokens.clone())
    else {
        return false;
    };
    for argument in arguments.iter().take(2) {
        let Expr::Lit(literal) = argument else {
            continue;
        };
        let syn::Lit::Str(literal) = &literal.lit else {
            continue;
        };
        let text = literal.value();
        let mut inside = false;
        let mut fields = 0usize;
        let mut dots = 0usize;
        let mut valid = true;
        for character in text.chars() {
            match character {
                '{' if !inside => {
                    inside = true;
                    fields = fields.saturating_add(1);
                }
                '}' if inside => inside = false,
                '.' if !inside => dots = dots.saturating_add(1),
                _ if !inside => valid = false,
                _ => (),
            }
        }
        let context = value.tokens.to_string().to_lowercase();
        let signing_input = ["header", "payload", "protected", "signing_input"]
            .iter()
            .any(|name| context.contains(name));
        if valid
            && !inside
            && ((fields == 3 && dots == 2) || (fields == 2 && dots == 1 && signing_input))
        {
            return true;
        }
    }
    false
}

pub(super) fn json_format(value: &syn::Macro) -> bool {
    let Ok(arguments) =
        Punctuated::<Expr, Token![,]>::parse_terminated.parse2(value.tokens.clone())
    else {
        return false;
    };
    arguments.iter().take(2).any(|argument| {
        let Expr::Lit(literal) = argument else {
            return false;
        };
        let syn::Lit::Str(literal) = &literal.lit else {
            return false;
        };
        let text = literal.value();
        text.contains('{') && text.contains('"') && text.contains(':')
    })
}

pub(super) fn catch_all(pattern: &syn::Pat) -> bool {
    match pattern {
        syn::Pat::Wild(_) => true,
        syn::Pat::Ident(value) => value
            .subpat
            .as_ref()
            .is_none_or(|(_, pattern)| catch_all(pattern)),
        syn::Pat::Paren(value) => catch_all(&value.pat),
        syn::Pat::Or(value) => value.cases.iter().any(catch_all),
        _ => false,
    }
}

// Resolve only visible call syntax. This is deliberately not type inference:
// forwarding through named locals still needs compiler tests and review.
pub(super) fn erased_error_origin(call: &syn::ExprMethodCall) -> Option<String> {
    if call.method != "map_err" || call.args.len() != 1 {
        return None;
    }
    let Expr::Closure(closure) = call.args.first()? else {
        return None;
    };
    if closure.inputs.len() != 1 {
        return None;
    }
    fn ignores(pattern: &syn::Pat, body: &Expr) -> bool {
        match pattern {
            syn::Pat::Wild(_) => true,
            syn::Pat::Ident(binding) if binding.subpat.is_none() => {
                !contains_ident(body.to_token_stream(), &binding.ident.to_string())
            }
            syn::Pat::Type(typed) => ignores(&typed.pat, body),
            _ => false,
        }
    }
    fn contains_ident(tokens: TokenStream, name: &str) -> bool {
        tokens.into_iter().any(|token| match token {
            TokenTree::Ident(ident) => ident == name,
            TokenTree::Group(group) => contains_ident(group.stream(), name),
            TokenTree::Punct(_) | TokenTree::Literal(_) => false,
        })
    }
    fn origin(expression: &Expr) -> Option<String> {
        match expression {
            Expr::Call(call) => match call.func.as_ref() {
                Expr::Path(value) => Some(path(&value.path)),
                _ => None,
            },
            Expr::Paren(value) => origin(&value.expr),
            Expr::Group(value) => origin(&value.expr),
            Expr::MethodCall(value) => origin(&value.receiver),
            _ => None,
        }
    }
    ignores(closure.inputs.first()?, &closure.body)
        .then(|| origin(&call.receiver))
        .flatten()
}

pub(super) fn token_paths(stream: TokenStream) -> Vec<Vec<String>> {
    let tokens: Vec<_> = stream.into_iter().collect();
    let mut output = Vec::new();
    for token in &tokens {
        if let TokenTree::Group(group) = token {
            output.extend(token_paths(group.stream()));
        }
    }
    let mut current = Vec::new();
    let mut colons = 0usize;
    for token in tokens {
        match token {
            TokenTree::Ident(ident) if current.is_empty() || colons == 2 => {
                current.push(ident.to_string());
                colons = 0;
            }
            TokenTree::Punct(punct) if punct.as_char() == ':' && !current.is_empty() => {
                colons = colons.saturating_add(1)
            }
            _ => {
                if current.len() > 1 {
                    output.push(current.clone());
                }
                current.clear();
                colons = 0;
            }
        }
    }
    if current.len() > 1 {
        output.push(current);
    }
    output
}
