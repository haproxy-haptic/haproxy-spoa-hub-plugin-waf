use std::collections::HashMap;
use std::fmt::Write as _;

use sha2::{Digest, Sha256};
use zentinel_modsec::{
    ModSecurity, Transaction,
    engine::{RuleMessage, phase::Phase},
    parser::{Action, LoggingAction, MetadataAction},
};

use super::field_name::BareNames;
use crate::backend::Request;
use crate::config::{MatchedDataLog, PluginConfig};

#[derive(Debug)]
pub(crate) struct Evaluation {
    pub(crate) rule_id: i32,
    pub(crate) action: &'static str,
    pub(crate) status: i32,
    pub(crate) data: String,
    pub(crate) anomaly_score: i32,
    pub(crate) rules_hit: i32,
    pub(crate) matched_rules: String,
    pub(crate) matched_var: String,
}

impl Evaluation {
    pub(super) fn allow() -> Self {
        Self {
            action: "allow",
            rule_id: 0,
            status: 0,
            data: String::new(),
            anomaly_score: 0,
            rules_hit: 0,
            matched_rules: String::new(),
            matched_var: String::new(),
        }
    }

    pub(super) fn error(status: i32) -> Self {
        Self {
            action: "deny",
            status,
            ..Self::allow()
        }
    }

    pub(super) fn allow_through(&mut self) {
        self.action = "allow";
        self.status = 0;
    }

    pub(super) fn denied(&self) -> bool {
        self.status != 0 || self.action != "allow"
    }
}

#[derive(Debug)]
struct RuleInfo {
    id: i64,
    severity: Option<u8>,
    log: bool,
    /// The rule's `msg` as written. The engine's [`RuleMessage`] has its macros
    /// expanded, which can put request content into it.
    msg: String,
    hit_json: String,
    report_hit: bool,
}

#[derive(Debug)]
pub(crate) struct RuleCatalog {
    rules: HashMap<String, RuleInfo, ahash::RandomState>,
    pub(super) log_matches: bool,
    data_log: MatchedDataLog,
    data_limit: i32,
}

impl RuleCatalog {
    pub(crate) fn new(engine: &ModSecurity, config: &PluginConfig) -> Self {
        let mut rules = HashMap::default();
        for phase in Phase::ALL {
            let phase_rules = engine.ruleset().rules_for_phase(phase);
            for rule in phase_rules {
                let Some(name) = &rule.id else { continue };
                let Ok(id) = name.parse::<i64>() else {
                    continue;
                };
                let mut severity = None;
                let mut crs_tag = false;
                let mut log = rule.phase == Phase::RequestBody;
                for action in &rule.actions {
                    match action {
                        Action::Metadata(MetadataAction::Severity(n)) => severity = Some(*n),
                        Action::Metadata(MetadataAction::Tag(tag)) if tag == "OWASP_CRS" => {
                            crs_tag = true
                        }
                        Action::Logging(LoggingAction::Log) => log = true,
                        Action::Logging(LoggingAction::NoLog) => log = false,
                        _ => (),
                    }
                }
                // Like Go Coraza, a chain whose starter has no message takes the
                // first one among its links.
                let msg =
                    std::iter::successors(Some(rule), |rule| phase_rules.get(rule.chain_next?))
                        .find_map(|rule| rule.metadata.msg.as_deref())
                        .unwrap_or_default();
                let priority = severity.map_or(-1, i16::from);
                rules.insert(
                    name.clone(),
                    RuleInfo {
                        id,
                        severity,
                        log,
                        msg: bounded(msg.as_bytes(), MAX_LOGGED_MESSAGE_BYTES),
                        report_hit: config.include_crs_control_rule_hits
                            || severity.is_some()
                            || !crs_tag,
                        hit_json: format!(r#"{{"i":{id},"s":{priority}}}"#),
                    },
                );
            }
        }
        Self {
            rules,
            log_matches: config.rule_match_log,
            data_log: config.matched_data_log,
            data_limit: config.matched_data_max_bytes,
        }
    }

    /// Reports the matched fields only when given the request they are checked against.
    pub(super) fn result(
        &self,
        tx: &Transaction,
        request: Option<&Request<'_>>,
        expose_data: bool,
        limit: i32,
    ) -> Evaluation {
        let mut result = Evaluation::allow();
        let interruption = tx.intervention();
        result.rule_id = interruption
            .and_then(|i| i.rule_ids.first())
            .and_then(|id| id.parse().ok())
            .unwrap_or(0);
        let mut json = String::new();
        for id in tx.matched_rules() {
            result.rules_hit = result.rules_hit.saturating_add(1);
            let Some(info) = self.rules.get(id) else {
                continue;
            };
            if result.rule_id == 0
                && interruption.is_none()
                && matches!(info.id, 949110 | 949111 | 959100 | 959101)
            {
                result.rule_id = info.id as i32;
            }
            if info.id > 0 && (info.report_hit || info.id == i64::from(result.rule_id)) {
                json.push(if json.is_empty() { '[' } else { ',' });
                json.push_str(&info.hit_json);
            }
            if let Some(severity @ 2..=5) = info.severity {
                result.anomaly_score += i32::from(7 - severity);
            }
        }
        if !json.is_empty() {
            json.push(']');
        }
        result.matched_rules = json;

        if let Some(interruption) = interruption {
            result.status = i32::from(interruption.status);
            result.action = if interruption.drop_connection {
                "drop"
            } else if interruption.url.is_some() {
                "redirect"
            } else {
                "deny"
            };
            if let Some(url) = interruption.url.as_ref().filter(|_| expose_data) {
                result.data = bounded(url.as_bytes(), limit);
            }
        } else if result.rule_id != 0 {
            result.action = "deny";
            result.status = 403;
        } else {
            return result;
        }
        if let Some(request) = request {
            result.matched_var =
                self.matched_variables(tx, result.rule_id, &BareNames::new(request));
        }
        result
    }

    fn matched_variables(&self, tx: &Transaction, preferred: i32, bare: &BareNames) -> String {
        let mut matches = Vec::new();
        for matched in tx.matched_data() {
            if !is_request_field(matched.variable.as_bytes()) {
                continue;
            }
            let Some(info) = matched.rule_id.as_ref().and_then(|id| self.rules.get(id)) else {
                continue;
            };
            let name = matched.variable.as_str();
            let rank = if preferred != 0 && info.id == i64::from(preferred) {
                0
            } else {
                1 + u16::from(info.severity.unwrap_or(u8::MAX))
            };
            matches.push((rank, name));
        }
        matches.sort_by_key(|&(rank, _)| rank);
        let mut names = Vec::with_capacity(MAX_MATCHED_FIELDS);
        for (_, name) in matches {
            let name = bare.reported_field(name);
            if !names.contains(&name) {
                names.push(name);
                if names.len() == MAX_MATCHED_FIELDS {
                    break;
                }
            }
        }
        names.join(",")
    }

    pub(super) fn log(&self, messages: &[RuleMessage]) {
        for line in messages.iter().filter_map(|m| self.log_line(m)) {
            log::warn!("{line}");
        }
    }

    fn log_line(&self, message: &RuleMessage) -> Option<String> {
        let rule_id = message.rule_id.as_ref()?;
        let rule = self.rules.get(rule_id).filter(|rule| rule.log)?;
        let bytes = message.data.as_deref().unwrap_or_default().as_bytes();
        let data = match self.data_log {
            MatchedDataLog::None => String::new(),
            MatchedDataLog::Truncate => bounded(bytes, self.data_limit),
            MatchedDataLog::Hash => sha256_hex(bytes),
        };
        let mut line = format!("WAF rule matched rule_id={rule_id} msg={:?}", rule.msg);
        if !data.is_empty() {
            let _ = write!(line, " data={data:?}");
        }
        Some(line)
    }
}

const MAX_MATCHED_FIELDS: usize = 5;
const MAX_LOGGED_MESSAGE_BYTES: i32 = 512;

fn is_request_field(name: &[u8]) -> bool {
    const INPUTS: &[&str] = &[
        "ARGS",
        "REQUEST_HEADERS",
        "REQUEST_COOKIES",
        "REQUEST_URI",
        "REQUEST_BODY",
        "REQUEST_LINE",
        "REQUEST_FILENAME",
        "REQUEST_METHOD",
        "REQUEST_PROTOCOL",
        "QUERY_STRING",
        "PATH_INFO",
        "FILES",
        "MULTIPART",
        "XML",
        "JSON",
    ];
    INPUTS
        .iter()
        .any(|prefix| name.starts_with(prefix.as_bytes()))
}

fn bounded(bytes: &[u8], limit: i32) -> String {
    if limit <= 0 {
        return String::new();
    }
    let limit = limit as usize;
    let mut value: String = bytes
        .iter()
        .take(limit)
        .map(|&b| {
            if (b' '..=b'~').contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect();
    if bytes.len() > limit {
        value.push_str("...");
    }
    value
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::from("sha256:"), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rust_backend::config::create_waf;

    fn get(query: &str) -> Request<'_> {
        Request {
            tx_id: "",
            src_ip: "",
            src_port: 0,
            dst_ip: "",
            dst_port: 0,
            method: "GET",
            path: "/",
            query,
            version: "HTTP/1.1",
            headers: b"",
            body: b"",
        }
    }

    #[test]
    fn verdict_retains_ordered_rule_hits_and_input_names_on_detect_only() {
        let engine = ModSecurity::from_string(
            r#"
SecRuleEngine On
SecRule ARGS_NAMES "@streq category" "id:1,phase:1,pass,severity:NOTICE"
SecRule ARGS:category "@streq books" "id:2,phase:1,deny,status:418,severity:CRITICAL"
"#,
        )
        .unwrap();
        let catalog = RuleCatalog::new(&engine, &PluginConfig::default());
        let mut tx = engine.new_transaction();
        let query = "category=books";
        tx.process_uri(&format!("/?{query}"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        let mut result = catalog.result(&tx, Some(&get(query)), true, 512);
        assert_eq!(
            (result.status, result.rule_id, result.rules_hit),
            (418, 2, 2)
        );
        assert_eq!(result.anomaly_score, 7);
        assert_eq!(result.matched_rules, r#"[{"i":1,"s":5},{"i":2,"s":2}]"#);
        assert_eq!(result.matched_var, "ARGS:category,ARGS_NAMES:category");
        assert!(result.data.is_empty());
        result.allow_through();
        assert!(!result.denied());
        assert_eq!(result.rule_id, 2);
        assert_eq!(result.anomaly_score, 7);
    }

    #[test]
    fn matched_field_list_ranks_the_blocking_chain_first() {
        let engine = ModSecurity::from_string(
            r#"
SecRuleEngine On
SecRule ARGS:fallback|ARGS:extra "@streq green" "id:1,phase:1,pass,severity:NOTICE"
SecRule ARGS:a|ARGS:other "@streq green" "id:2,phase:1,pass,severity:CRITICAL"
SecRule REQUEST_METHOD "@streq GET" "id:3,phase:1,pass,chain"
SecRule ARGS:missing "@streq green" "t:none"
SecRule ARGS:a|ARGS:b "@streq green" "id:4,phase:1,deny,chain"
SecRule ARGS:b|ARGS:c "@streq green" "t:none"
"#,
        )
        .unwrap();
        let catalog = RuleCatalog::new(&engine, &PluginConfig::default());
        let mut tx = engine.new_transaction();
        let query = "fallback=green&extra=green&other=green&a=green&b=green&c=green";
        tx.process_uri(&format!("/?{query}"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        let result = catalog.result(&tx, Some(&get(query)), true, 512);
        assert_eq!((result.status, result.rule_id), (403, 4));
        assert_eq!(result.matched_var, "ARGS:a,ARGS:b,ARGS:fallback");
    }

    #[test]
    fn exposed_redirect_data_uses_the_configured_byte_limit() {
        let engine = ModSecurity::from_string(
            r#"SecRuleEngine On
SecRule REQUEST_METHOD "@streq GET" "id:3,phase:1,redirect:/target,status:307""#,
        )
        .unwrap();
        let catalog = RuleCatalog::new(&engine, &PluginConfig::default());
        let mut tx = engine.new_transaction();
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        let result = catalog.result(&tx, None, true, 4);
        assert_eq!((result.action, result.status), ("redirect", 307));
        assert_eq!(result.data, "/tar...");
        assert!(catalog.result(&tx, None, false, 4).data.is_empty());
        assert_eq!(bounded(b"a\n\xff", 3), "a..");
    }

    #[test]
    fn hashed_data_is_lowercase_hex_sha256() {
        assert_eq!(
            sha256_hex(b"abc"),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b""),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    fn logged(directives: &str, uri: &str, mode: MatchedDataLog, limit: i32) -> Vec<String> {
        let config = PluginConfig {
            rule_match_log: true,
            matched_data_log: mode,
            matched_data_max_bytes: limit,
            ..PluginConfig::default()
        };
        let _guard = crate::plugin::TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let waf = create_waf(directives, None, 4096, 4096, 4096, &config).unwrap();
        let mut tx = waf.engine.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.add_request_header_bytes(b"User-Agent", b"canary-agent")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        tx.messages()
            .iter()
            .filter_map(|message| waf.catalog.log_line(message))
            .collect()
    }

    /// Go Coraza's `TestRuleMatchLog...` tests expect the same messages.
    #[test]
    fn logged_message_keeps_its_macros_unexpanded() {
        for (rule, want) in [
            (
                r#"SecRule ARGS "@rx canary" "id:1,phase:1,pass,log,msg:'Found %{MATCHED_VAR} in %{MATCHED_VAR_NAME}'""#,
                "Found %{MATCHED_VAR} in %{MATCHED_VAR_NAME}",
            ),
            (
                r#"SecRule ARGS "@rx canary" "id:1,phase:1,pass,log,msg:'Agent %{REQUEST_HEADERS.User-Agent}'""#,
                "Agent %{REQUEST_HEADERS.User-Agent}",
            ),
            (
                r#"SecRule ARGS "@rx canary" "id:1,phase:1,pass,log,msg:'Seen %{TX.seen}',setvar:'tx.seen=%{MATCHED_VAR}'""#,
                "Seen %{TX.seen}",
            ),
            (
                r#"SecRule ARGS "@rx canary" "id:1,phase:1,pass,log,msg:'Attack, detected',logdata:'%{MATCHED_VAR}'""#,
                "Attack, detected",
            ),
            (
                r#"SecRule ARGS "@rx canary" "id:1,phase:1,pass,log,msg:'The \'UP\' prefix, a \"magic\" %{MATCHED_VAR}'""#,
                r#"The 'UP' prefix, a "magic" %{MATCHED_VAR}"#,
            ),
            (
                r#"SecRule ARGS "@rx canary" "id:1,phase:1,pass,log,msg:%{MATCHED_VAR},logdata:'x'""#,
                "%{MATCHED_VAR}",
            ),
            (
                r#"SecRule ARGS "@rx canary" "id:1,phase:1,pass,log,logdata:'%{MATCHED_VAR}'""#,
                "",
            ),
            (
                r#"SecRule ARGS "!@streq msg:'wrong'" "id:1,phase:1,pass,log,msg:'right %{MATCHED_VAR}'""#,
                "right %{MATCHED_VAR}",
            ),
            (
                r#"SecAction "id:1,phase:1,pass,log,msg:'Query %{QUERY_STRING}'""#,
                "Query %{QUERY_STRING}",
            ),
            (
                r#"SecRule ARGS "@rx canary" "id:1,phase:1,pass,log,msg:'Starter %{MATCHED_VAR}',chain"
SecRule ARGS "@rx canary" "msg:'Link %{MATCHED_VAR}'""#,
                "Starter %{MATCHED_VAR}",
            ),
            (
                r#"SecRule ARGS "@rx canary" "id:1,phase:1,pass,log,chain"
SecRule ARGS "@rx canary" "msg:'Link %{MATCHED_VAR}'""#,
                "Link %{MATCHED_VAR}",
            ),
        ] {
            for mode in [
                MatchedDataLog::None,
                MatchedDataLog::Hash,
                MatchedDataLog::Truncate,
            ] {
                let directives = format!("SecRuleEngine On\n{rule}");
                let lines = logged(&directives, "/?q=canary+hunter2", mode, 128);
                assert_eq!(lines.len(), 1, "{rule}: {lines:?}");
                let start = format!("WAF rule matched rule_id=1 msg={want:?}");
                assert!(lines[0].starts_with(&start), "{mode:?} {rule}: {lines:?}");
                if mode != MatchedDataLog::Truncate {
                    assert!(!lines[0].contains("canary"), "{mode:?} {rule}: {lines:?}");
                }
            }
        }
    }

    /// CRS 921180 puts the parameter's name into its message.
    #[test]
    fn logged_message_of_a_crs_rule_omits_the_parameter_name() {
        let directives = r#"Include @coraza.conf-recommended
Include @crs-setup.conf.example
SecAction "id:9001,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=3,setvar:tx.detection_paranoia_level=3"
Include @owasp_crs/*.conf
SecRuleEngine On"#;
        let uri = "/?canary%20hunter2=1&canary%20hunter2=2";
        let lines = logged(directives, uri, MatchedDataLog::None, 128);
        let want = r#"WAF rule matched rule_id=921180 msg="HTTP Parameter Pollution (%{MATCHED_VAR_NAME})""#;
        assert!(lines.iter().any(|line| line == want), "{lines:?}");
        assert!(!lines.concat().contains("canary"), "{lines:?}");
    }

    #[test]
    fn logged_data_follows_the_configured_mode() {
        let rule = r#"SecRuleEngine On
SecRule ARGS "@rx canary" "id:1,phase:1,pass,log,msg:'Found %{MATCHED_VAR}',logdata:'%{MATCHED_VAR}'""#;
        let line = |mode, limit| logged(rule, "/?q=canary", mode, limit).concat();
        let start = r#"WAF rule matched rule_id=1 msg="Found %{MATCHED_VAR}""#;
        assert_eq!(line(MatchedDataLog::None, 128), start);
        assert_eq!(
            line(MatchedDataLog::Hash, 128),
            format!("{start} data={:?}", sha256_hex(b"canary"))
        );
        assert_eq!(
            line(MatchedDataLog::Truncate, 3),
            format!(r#"{start} data="can...""#)
        );
        assert_eq!(line(MatchedDataLog::Truncate, 0), start);
    }
}
