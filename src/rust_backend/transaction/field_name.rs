//! The client chooses the names of arguments, cookies, headers and form parts,
//! so a name can be request content. Keep the rules equal to those in
//! `go/field_name.go`; `src/matched_var_tests.rs` runs the same requests
//! through both.
use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;

use super::headers;
use crate::backend::Request;

/// Stands in for a name that is not reported. A reported name never contains `<`.
const WITHHELD: &str = "<withheld>";

const MAX_NAME_BYTES: usize = 100;

/// Words joined by dots or brackets (`filter[name]`, `json.user.id`) with at
/// most three digits each, as tokens and account numbers have more. Names from
/// XML bodies may also hold `ns:element` and `@attribute`.
static PLAIN_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[A-Za-z_$][A-Za-z_-]*(?:[0-9][A-Za-z_-]*){0,3}(?:[.\[\]]+\$?[A-Za-z_-]*(?:[0-9][A-Za-z_-]*){0,3})*|xml(?:[.:]@?[A-Za-z_-]*(?:[0-9][A-Za-z_-]*){0,3})+)$")
        .expect("valid pattern")
});

/// The arguments and cookies a request names without a value. Read from the
/// request itself: the engine reports a value only after transformations.
#[derive(Debug, Default)]
pub(super) struct BareNames {
    args: HashSet<Vec<u8>>,
    cookies: HashSet<Vec<u8>>,
}

impl BareNames {
    pub(super) fn new(request: &Request<'_>) -> Self {
        let mut bare = Self::default();
        let uri = format!("{}?{}", request.path, request.query);
        let uri = uri.split('#').next().unwrap_or_default();
        if let Some((_, query)) = uri.split_once('?') {
            add_bare(&mut bare.args, query.as_bytes(), b'&');
        }
        // Whatever its content type: a policy can choose the form parser for any body.
        add_bare(&mut bare.args, request.body, b'&');
        for (name, value) in headers(request.headers) {
            if name.eq_ignore_ascii_case(b"cookie") {
                add_bare(&mut bare.cookies, value, b';');
            }
        }
        bare
    }

    /// Names a matched field without repeating request content.
    pub(super) fn reported_field(&self, variable: &str) -> String {
        let (collection, name) = match variable.split_once(':') {
            None | Some((_, "")) => return variable.trim_end_matches(':').to_owned(),
            Some(parts) => parts,
        };
        if collection == "XML" {
            return if name.contains('@') {
                "XML://@*"
            } else {
                "XML:/*"
            }
            .to_owned();
        }
        let key = name.to_ascii_lowercase().into_bytes();
        // Go Coraza keys FILES_SIZES by the client's filename.
        let withheld = collection == "FILES_SIZES"
            || name.len() > MAX_NAME_BYTES
            || !PLAIN_NAME.is_match(name)
            || collection.starts_with("ARGS") && self.args.contains(&key)
            || collection.starts_with("REQUEST_COOKIES") && self.cookies.contains(&key);
        format!("{collection}:{}", if withheld { WITHHELD } else { name })
    }
}

/// Adds the names in `text` that have no value. A value of only `=` is none
/// either: base64 ends like that.
fn add_bare(names: &mut HashSet<Vec<u8>>, text: &[u8], separator: u8) {
    for pair in text.split(|&b| b == separator) {
        let pair = trim_unprintable(pair);
        let end = pair.iter().position(|&b| b == b'=').unwrap_or(pair.len());
        let (name, value) = pair.split_at(end);
        if value.iter().all(|&b| b == b'=') {
            let name = form_decoded(name);
            names.insert(trim_unprintable(&name).to_ascii_lowercase());
        }
    }
}

/// Trims at least what either engine trims around a cookie.
fn trim_unprintable(mut text: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = text
        && !first.is_ascii_graphic()
    {
        text = rest;
    }
    while let [rest @ .., last] = text
        && !last.is_ascii_graphic()
    {
        text = rest;
    }
    text
}

/// Keeps invalid escapes: `PLAIN_NAME` rejects a name with a `%`.
fn form_decoded(text: &[u8]) -> Vec<u8> {
    let hex = |b: u8| (b as char).to_digit(16).map(|digit| digit as u8);
    let mut decoded = Vec::with_capacity(text.len());
    let mut rest = text;
    while let [first, tail @ ..] = rest {
        rest = tail;
        if let (b'%', [high, low, after @ ..]) = (*first, tail)
            && let (Some(high), Some(low)) = (hex(*high), hex(*low))
        {
            decoded.push(high << 4 | low);
            rest = after;
        } else {
            decoded.push(if *first == b'+' { b' ' } else { *first });
        }
    }
    decoded
}
