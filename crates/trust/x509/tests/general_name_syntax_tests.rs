// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Borrowed URI and mailbox grammar, bounds and redacted diagnostics.

#![allow(clippy::unwrap_used)]

use reallyme_trust_x509::{
    validate_general_name_mailbox, validate_general_name_uri, GeneralNameSyntaxErrorReason,
    MAX_X509_CERTIFICATE_DER_BYTES,
};

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn protected_uri_address_checks_preserve_the_original_host_admission() {
    use reallyme_trust_x509::validate_certificate_general_name_uri;
    use std::net::{Ipv4Addr, Ipv6Addr};

    let invalid = Err(GeneralNameSyntaxErrorReason::InvalidUriAuthority);
    let octets = ["0", "1", "9", "10", "99", "100", "255", "256", "01", "001"];
    for first in octets {
        for second in octets {
            for third in octets {
                for fourth in octets {
                    let host = format!("{first}.{second}.{third}.{fourth}");
                    let uri = format!("https://{host}/Path%2fValue");
                    let expected = host
                        .parse::<Ipv4Addr>()
                        .map(|_| ())
                        .map_err(|_| GeneralNameSyntaxErrorReason::InvalidUriAuthority);
                    assert_eq!(
                        validate_certificate_general_name_uri(&uri).map_err(|error| error.reason()),
                        expected,
                        "{uri}"
                    );
                }
            }
        }
    }
    for host in [
        "::",
        "::1",
        "2001:DB8:0000:0000:0000:0000:0000:0001",
        "2001:db8::1",
        "::ffff:192.0.2.1",
        "1:2:3:4:5:6:192.0.2.1",
        "::ffff:192.000.2.1",
        "v1.a:b",
        "fe80::1%eth0",
        "fe80::1%25eth0",
        "1:2:3:4:5:6:7:8:9",
        ":::",
    ] {
        let uri = format!("https://[{host}]/Path%2fValue");
        let generic = validate_general_name_uri(&uri).map_err(|error| error.reason());
        let expected = generic.and_then(|()| {
            if host.parse::<Ipv6Addr>().is_ok() {
                Ok(())
            } else {
                invalid
            }
        });
        assert_eq!(
            validate_certificate_general_name_uri(&uri).map_err(|error| error.reason()),
            expected,
            "{uri}"
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn uri_validation_is_generic_borrowed_and_does_not_repair_input() {
    for value in [
        "https://issuer.example/Path%2fsegment?x=1#fragment",
        "urn:example:issuer",
        "mailto:Name@issuer.example",
        "ldap://directory.example/cn=issuer",
        "https://[2001:db8::1]/crl",
        "custom:/opaque",
    ] {
        assert_eq!(validate_general_name_uri(value), Ok(()), "{value}");
    }
    for value in [
        "",
        "relative/path",
        "1scheme:part",
        "https:",
        "custom:#fragment",
        "https://issuer.example/a b",
        "https://issuer.example/%zz",
        "https://issuer.example/%",
        "https://[bad]/crl",
        "https://issuer.example/\n",
        "https://é.example/",
        "https://issuer.example/\\x",
    ] {
        assert_eq!(
            validate_general_name_uri(value).map_err(|error| error.reason()),
            Err(GeneralNameSyntaxErrorReason::InvalidUri),
            "{value}"
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn mailbox_accepts_mailbox_grammar_without_contact_profile_policy() {
    for value in [
        "Person+role@Issuer.Example",
        "a.b@issuer.example",
        "!#$%&'*+-/=?^_`{|}~@a.example",
        "\"quoted local\"@issuer.example",
        "\"a@b\"@issuer.example",
        "\"\"@issuer.example",
        "\"a\\\"b\"@issuer.example",
        "user@[192.0.2.1]",
        "user@[001.002.003.004]",
        "user@[IPv6:2001:db8::1]",
        "user@[ipv6:::1]",
    ] {
        assert_eq!(validate_general_name_mailbox(value), Ok(()), "{value}");
    }
    for value in [
        "",
        "user",
        "@issuer.example",
        "user@localhost",
        ".user@a.example",
        "a..b@a.example",
        "a.@a.example",
        "Name <user@issuer.example>",
        "user(comment)@issuer.example",
        "user@bad_domain.example",
        "user@-bad.example",
        "user@bad-.example",
        "user@a..example",
        "user@issuer.example.",
        "a b@issuer.example",
        "user@é.example",
        "é@issuer.example",
        "\"a\tb\"@issuer.example",
        "user@[256.0.0.1]",
        "user@[1.2.3]",
        "user@[1.2.3.4.5]",
        "user@[0000.0.0.1]",
        "user@[IPv6:bad]",
        "user@[IPv6:v1.a:b]",
        "user@[Future:]",
        "user@[bad_:text]",
        "\"unfinished\\\"@issuer.example",
        "a\"b@issuer.example",
        "a@b@issuer.example",
    ] {
        assert_eq!(
            validate_general_name_mailbox(value).map_err(|error| error.reason()),
            Err(GeneralNameSyntaxErrorReason::InvalidMailbox),
            "{value}"
        );
    }
    assert_eq!(
        validate_general_name_mailbox("user@[Future:address]").map_err(|error| error.reason()),
        Err(GeneralNameSyntaxErrorReason::UnsupportedAddressLiteral)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn syntax_limits_and_diagnostics_are_fixed_and_redacted() {
    let accepted = format!("x:{}", "a".repeat(MAX_X509_CERTIFICATE_DER_BYTES - 2));
    assert_eq!(validate_general_name_uri(&accepted), Ok(()));
    let oversized = "a".repeat(MAX_X509_CERTIFICATE_DER_BYTES + 1);
    for error in [
        validate_general_name_uri(&oversized).unwrap_err(),
        validate_general_name_mailbox(&oversized).unwrap_err(),
    ] {
        assert_eq!(error.reason(), GeneralNameSyntaxErrorReason::InputTooLarge);
        assert!(!format!("{error:?}").contains(&oversized));
        assert_eq!(error.to_string(), "certificate GeneralName syntax rejected");
    }
    let local = "a".repeat(64);
    assert_eq!(
        validate_general_name_mailbox(&format!("{local}@a.example")),
        Ok(())
    );
    assert_eq!(
        validate_general_name_mailbox(&format!("a{local}@a.example"))
            .map_err(|error| error.reason()),
        Err(GeneralNameSyntaxErrorReason::InvalidMailbox)
    );
    let domain = format!("{}.example", "a".repeat(63));
    assert_eq!(
        validate_general_name_mailbox(&format!("a@{domain}")),
        Ok(())
    );
    assert_eq!(
        validate_general_name_mailbox(&format!("a@a{domain}")).map_err(|error| error.reason()),
        Err(GeneralNameSyntaxErrorReason::InvalidMailbox)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn certificate_uri_authorities_are_checked_without_changing_generic_admission() {
    use reallyme_trust_x509::validate_certificate_general_name_uri;
    for value in [
        "https://Issuer.Example/Case%2fSensitive",
        "https://issuer.example./crl",
        "https://example./crl",
        "https://xn--bcher-kva.example/crl",
        "ldap://user:pass@directory.example:389/cn=issuer",
        "https://192.0.2.1/crl",
        "https://[2001:db8::1]/ocsp",
        "https://[::ffff:192.0.2.1]:443/ocsp",
        "urn:example:issuer",
        "mailto:Name@issuer.example",
        "custom:/opaque",
    ] {
        assert_eq!(
            validate_certificate_general_name_uri(value),
            Ok(()),
            "{value}"
        );
    }
    for value in [
        "https:///contact",
        "https://:443/contact",
        "https://user@/contact",
        "https://bad_name.example/crl",
        "https://-bad.example/crl",
        "https://bad-.example/crl",
        "https://a..example/crl",
        "https://localhost/crl",
        "https://./crl",
        "https://issuer.example../crl",
        "https://*.example/crl",
        "https://%65xample.com/crl",
        "https://256.1.2.3/crl",
        "https://192.168.001.1/crl",
        "https://1.2.3/crl",
        "https://[v1.a:b]/crl",
    ] {
        assert_eq!(validate_general_name_uri(value), Ok(()), "{value}");
        assert_eq!(
            validate_certificate_general_name_uri(value).map_err(|error| error.reason()),
            Err(GeneralNameSyntaxErrorReason::InvalidUriAuthority),
            "{value}"
        );
    }
    for value in [
        "relative/path",
        "https://[invalid]/crl",
        "https://issuer.example/%zz",
    ] {
        assert_eq!(
            validate_certificate_general_name_uri(value).map_err(|error| error.reason()),
            Err(GeneralNameSyntaxErrorReason::InvalidUri)
        );
    }
    let label = "a".repeat(63);
    let name = format!("{label}.{label}.{label}.{}", "a".repeat(61));
    assert_eq!(name.len(), 253);
    assert_eq!(
        validate_certificate_general_name_uri(&format!("x://{name}./")),
        Ok(())
    );
    for name in [
        format!("a{name}"),
        format!("{name}a"),
        format!("a{label}.example"),
    ] {
        assert_eq!(
            validate_certificate_general_name_uri(&format!("x://{name}/"))
                .map_err(|error| error.reason()),
            Err(GeneralNameSyntaxErrorReason::InvalidUriAuthority)
        );
    }
    let oversized = "a".repeat(MAX_X509_CERTIFICATE_DER_BYTES + 1);
    assert_eq!(
        validate_certificate_general_name_uri(&oversized).map_err(|error| error.reason()),
        Err(GeneralNameSyntaxErrorReason::InputTooLarge)
    );
}
