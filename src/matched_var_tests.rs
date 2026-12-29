//! `matched_var` for the same requests on whichever engine this build selects:
//! CI runs the tests with each one, so both must meet the same expectations.
use crate::backend::{Request, TransactionCache, create_waf, evaluate_request};
use crate::config::PluginConfig;
use crate::plugin::TEST_LOCK;

const FORM: &str = "application/x-www-form-urlencoded";
const JSON: &str = "application/json";
const XML: &str = "text/xml";
const MULTIPART: &str = "multipart/form-data; boundary=b";

#[derive(Default)]
struct Sent<'a> {
    query: &'a str,
    /// Name and value pairs, each followed by a NUL.
    headers: &'a str,
    content_type: &'a str,
    body: &'a str,
}

fn query(query: &str) -> Sent<'_> {
    Sent {
        query,
        ..Sent::default()
    }
}

fn headers(headers: &str) -> Sent<'_> {
    Sent {
        headers,
        ..Sent::default()
    }
}

fn body<'a>(content_type: &'a str, body: &'a str) -> Sent<'a> {
    Sent {
        content_type,
        body,
        ..Sent::default()
    }
}

fn matched_var(directives: &str, sent: &Sent) -> String {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    let config = PluginConfig::default();
    let waf = create_waf(directives, None, 65536, 65536, 0, &config).unwrap();
    let mut headers = format!("Host\0example.com\0{}", sent.headers);
    if !sent.content_type.is_empty() {
        headers.push_str(&format!("Content-Type\0{}\0", sent.content_type));
    }
    let result = evaluate_request(
        &waf,
        &TransactionCache::default(),
        Request {
            tx_id: "matched-var",
            src_ip: "192.0.2.1",
            src_port: 40000,
            dst_ip: "192.0.2.2",
            dst_port: 80,
            method: if sent.body.is_empty() { "GET" } else { "POST" },
            path: "/probe",
            query: sent.query,
            version: "HTTP/1.1",
            headers: headers.as_bytes(),
            body: sent.body.as_bytes(),
        },
        &config,
        true,
    )
    .unwrap();
    result.matched_var_str().to_owned()
}

/// The field reported when a rule matches everything in `target`. Go Coraza
/// names an argument's origin and keeps the case of a header; the Rust engine
/// names the collection the rule named and lowercases headers.
fn reported(target: &str, sent: &Sent) -> String {
    let directives = format!(
        r#"SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "@beginsWith application/json" "id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:Content-Type "@beginsWith text/xml" "id:2,phase:1,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule {target} "@unconditionalMatch" "id:3,phase:2,deny,status:403"
"#
    );
    let reported = matched_var(&directives, sent);
    let own_fields: Vec<_> = reported
        .split(',')
        .filter(|field| !field.ends_with(":Content-Type"))
        .collect();
    let field = own_fields
        .join(",")
        .replace("ARGS_GET", "ARGS")
        .replace("ARGS_POST", "ARGS");
    if target.starts_with("REQUEST_HEADERS") {
        field.to_ascii_lowercase()
    } else {
        field
    }
}

#[test]
fn ordinary_names_are_reported() {
    for (target, sent, want) in [
        ("ARGS", query("category=books"), "ARGS:category"),
        ("ARGS_NAMES", query("category=books"), "ARGS_NAMES:category"),
        ("ARGS", query("filter%5Bname%5D=x"), "ARGS:filter[name]"),
        ("ARGS", query("$filter=x"), "ARGS:$filter"),
        ("ARGS", query("items[0].sku=x"), "ARGS:items[0].sku"),
        ("ARGS", body(FORM, "category=books"), "ARGS:category"),
        (
            "ARGS",
            body(JSON, r#"{"user":{"first_name":"x"}}"#),
            "ARGS:json.user.first_name",
        ),
        (
            "ARGS",
            body(
                MULTIPART,
                "--b\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nx\r\n--b--\r\n",
            ),
            "ARGS:title",
        ),
        (
            "REQUEST_COOKIES",
            headers("Cookie\0theme=dark\0"),
            "REQUEST_COOKIES:theme",
        ),
        (
            "REQUEST_COOKIES_NAMES",
            headers("Cookie\0theme=dark\0"),
            "REQUEST_COOKIES_NAMES:theme",
        ),
        (
            "REQUEST_HEADERS:X-Api-Version",
            headers("X-Api-Version\0v\0"),
            "request_headers:x-api-version",
        ),
        ("REQUEST_METHOD", query(""), "REQUEST_METHOD"),
        ("QUERY_STRING", query("hunter"), "QUERY_STRING"),
    ] {
        assert_eq!(reported(target, &sent), want, "{target}");
    }
}

#[test]
fn a_name_without_a_value_is_withheld() {
    for (target, sent, want) in [
        ("ARGS", query("hunter"), "ARGS:<withheld>"),
        ("ARGS_NAMES", query("hunter"), "ARGS_NAMES:<withheld>"),
        ("ARGS", query("%68unter"), "ARGS:<withheld>"),
        ("ARGS", query("hunter+"), "ARGS:<withheld>"),
        ("ARGS", query("hunter#top"), "ARGS:<withheld>"),
        ("ARGS", query("hunter="), "ARGS:<withheld>"),
        // Base64 padding, not a name and its value.
        ("ARGS", query("aHVudGVyCg=="), "ARGS:<withheld>"),
        ("ARGS", query("hunter&hunter=x"), "ARGS:<withheld>"),
        ("ARGS", body(FORM, "hunter"), "ARGS:<withheld>"),
        ("ARGS_NAMES", body(FORM, "hunter"), "ARGS_NAMES:<withheld>"),
        (
            "REQUEST_COOKIES",
            headers("Cookie\0hunter\0"),
            "REQUEST_COOKIES:<withheld>",
        ),
        (
            "REQUEST_COOKIES_NAMES",
            headers("Cookie\0; \thunter \0"),
            "REQUEST_COOKIES_NAMES:<withheld>",
        ),
    ] {
        assert_eq!(reported(target, &sent), want, "{target}");
    }
}

#[test]
fn a_name_that_is_not_a_plain_identifier_is_withheld() {
    let long = format!("{}=x", "a".repeat(101));
    for name in [
        "CANARY'%20UNION%20SELECT=x",
        "canary.person%40example.org=x",
        "%7B%22password%22:%22hunter=x",
        "a,REQUEST_URI=x",
        "%3Cwithheld%3E=x",
        "hunter%0A=x",
        "hunter%00=x",
        "h%C3%BCnter=x",
        "4111111111111111=x",
        "9f86d081884c7d659a2f=x",
        "session.9f86d081=x",
        &long,
    ] {
        assert_eq!(reported("ARGS", &query(name)), "ARGS:<withheld>", "{name}");
        assert_eq!(
            reported("ARGS_NAMES", &query(name)),
            "ARGS_NAMES:<withheld>",
            "{name}"
        );
    }
    for (target, sent, want) in [
        (
            "ARGS",
            body(JSON, r#"{"canary.person@example.org":"x"}"#),
            "ARGS:<withheld>",
        ),
        (
            "REQUEST_COOKIES",
            headers("Cookie\0user@example.org=x\0"),
            "REQUEST_COOKIES:<withheld>",
        ),
        (
            "REQUEST_HEADERS:/9f86/",
            headers("X-9f86d081884c7d65\0x\0"),
            "request_headers:<withheld>",
        ),
        (
            "REQUEST_HEADERS_NAMES:/9f86/",
            headers("X-9f86d081884c7d65\0x\0"),
            "request_headers_names:<withheld>",
        ),
        (
            "MULTIPART_PART_HEADERS",
            body(
                MULTIPART,
                "--b\r\nContent-Disposition: form-data; name=\"user@example.org\"\r\n\r\nx\r\n--b--\r\n",
            ),
            "MULTIPART_PART_HEADERS:<withheld>",
        ),
    ] {
        assert_eq!(reported(target, &sent), want, "{target}");
    }
}

/// Go Coraza keys `FILES_SIZES` by the filename the client sent.
#[test]
fn a_filename_is_never_reported() {
    let upload = "--b\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"hunter\"\r\n\r\nx\r\n--b--\r\n";
    assert_eq!(
        reported("FILES_SIZES", &body(MULTIPART, upload)),
        "FILES_SIZES:<withheld>"
    );
    for target in ["FILES", "FILES_NAMES", "MULTIPART_FILENAME"] {
        let got = reported(target, &body(MULTIPART, upload));
        assert!(!got.is_empty() && !got.contains("hunter"), "{got}");
    }
}

/// The Rust engine names the element path; Go Coraza has these two selectors.
#[test]
fn xml_is_reported_as_the_selector_an_exclusion_uses() {
    let order = body(XML, r#"<hunter id="x">y</hunter>"#);
    assert_eq!(reported("XML:/*", &order), "XML:/*");
    assert_eq!(reported("XML://@*", &order), "XML://@*");
}

#[test]
fn core_rule_set_matches_report_no_request_content() {
    let directives = "Include @coraza.conf-recommended\nInclude @crs-setup.conf.example\n\
         Include @owasp_crs/*.conf\nSecRuleEngine On\nSecRequestBodyAccess On\n";
    let attack = "CANARY' UNION SELECT password FROM users-- -";
    let encoded = attack.replace(' ', "%20");
    let form = "CANARY hunter' OR 1 LIKE 1 UNION SELECT password FROM users";
    let json = r#"{"password":"CANARY' OR 1=1 UNION SELECT password FROM users"}"#;
    let email = r#"{"canary.person@example.org":"x' UNION SELECT password FROM users-- -"}"#;
    for sent in [
        query(&encoded),
        body(FORM, form),
        body(FORM, json),
        body(JSON, email),
    ] {
        let got = matched_var(directives, &sent);
        assert!(got.contains(":<withheld>"), "{got}");
        for content in ["canary", "password", "union", "example.org"] {
            assert!(!got.to_ascii_lowercase().contains(content), "{got}");
        }
    }
    let got = matched_var(directives, &query(&format!("category={encoded}")));
    assert!(got.contains(":category"), "{got}");
}
