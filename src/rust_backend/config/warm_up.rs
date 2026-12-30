//! Compiles a rule set's regular expressions before it serves requests. The
//! engine only checks an `@rx` pattern's syntax when it loads the rules and
//! compiles the pattern for the first value that reaches the rule, which can
//! take a request longer than the plugin's timeout.
use std::panic::{AssertUnwindSafe, catch_unwind};

use zentinel_modsec::engine::ruleset::CompiledRule;
use zentinel_modsec::parser::OperatorName;

use super::diagnostics::failed_regexes;

/// The engine searches a value of this length with every pattern whose
/// shortest match isn't longer. Shorter values can skip the search.
const MIN_VALUE: usize = 1024;
/// More than any CRS pattern asks for.
const MAX_VALUE: usize = 256 * 1024;

/// How many `@rx` rules there are, and how many may still have to compile
/// their pattern during a request.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct WarmUp {
    pub(super) patterns: usize,
    pub(super) cold: usize,
}

/// Run the operator of every `@rx` rule once on a fixed string, the only way
/// to make the engine compile its pattern. Replace this once the engine can
/// compile them on request:
/// <https://github.com/zentinelproxy/zentinel-modsec/issues/209>.
///
/// No transaction is involved, so nothing is counted, logged or
/// audited. A pattern that can't be compiled here changes nothing: its rule
/// behaves as it would without the attempt.
pub(super) fn compile_patterns<'a>(rules: impl IntoIterator<Item = &'a CompiledRule>) -> WarmUp {
    let mut result = WarmUp {
        patterns: 0,
        cold: 0,
    };
    let value = "x".repeat(MAX_VALUE);
    for rule in rules {
        if rule.operator_spec.name != OperatorName::Rx {
            continue;
        }
        result.patterns += 1;
        let length = value_length(rule);
        // The engine compiles a pattern with a macro for each request.
        if rule.operand_has_macro || length > MAX_VALUE {
            result.cold += 1;
            continue;
        }
        let run = || failed_regexes(|| drop(rule.operator.execute(&value[..length])));
        let failure = match catch_unwind(AssertUnwindSafe(run)) {
            Ok(failures) => failures.into_iter().next(),
            Err(_) => Some("the engine panicked".to_owned()),
        };
        if let Some(reason) = failure {
            result.cold += 1;
            let id = rule.id.as_deref().unwrap_or("(chain)");
            log::warn!("WAF rule {id}: its regular expression could not be compiled: {reason}");
        }
    }
    result
}

/// A length no match of the rule's pattern has to exceed. Each byte of a
/// pattern asks for at most one byte of the value, times the counted
/// repetitions it is in.
fn value_length(rule: &CompiledRule) -> usize {
    let widths = rule.operator.minimum_match_widths();
    if widths.is_some_and(|(shortest, ..)| shortest <= MIN_VALUE) {
        return MIN_VALUE;
    }
    let pattern = &rule.operator_spec.argument;
    pattern
        .split('{')
        .skip(1)
        .filter_map(|rest| {
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            rest[..digits].parse::<usize>().ok()
        })
        .filter(|&count| count > 1)
        .fold(pattern.len(), usize::saturating_mul)
        .max(MIN_VALUE)
}

#[cfg(test)]
mod tests {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;
    use std::sync::Arc;

    use zentinel_modsec::ModSecurity;
    use zentinel_modsec::engine::phase::Phase;
    use zentinel_modsec::operators::{Operator, OperatorResult};

    use super::*;
    use crate::config::PluginConfig;
    use crate::plugin::TEST_LOCK;
    use crate::rust_backend::config::{Waf, create_waf};

    const CRS: &str = "Include @coraza.conf-recommended\nInclude @crs-setup.conf.example\nInclude @owasp_crs/*.conf";
    /// Valid syntax, but its program exceeds the `regex` crate's size limit.
    const TOO_LARGE: &str = r#"SecRuleEngine On
SecRule ARGS "@rx \w{0,100000}" "id:1,phase:1,deny,status:403"
SecRule ARGS "@rx attack" "id:2,phase:1,deny,status:403""#;

    /// Counts what the current thread allocates: compiling a pattern
    /// allocates its program, running a compiled one again does not.
    struct Counting;

    thread_local! {
        static ALLOCATED: Cell<usize> = const { Cell::new(0) };
    }

    // SAFETY: every call is passed to the system allocator unchanged.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let _ = ALLOCATED.try_with(|bytes| bytes.set(bytes.get() + layout.size()));
            unsafe { System.alloc(layout) }
        }
        unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
            unsafe { System.dealloc(pointer, layout) }
        }
    }

    #[global_allocator]
    static COUNTING: Counting = Counting;

    fn allocated(run: impl FnOnce()) -> usize {
        let before = ALLOCATED.get();
        run();
        ALLOCATED.get() - before
    }

    fn load(directives: &str) -> Waf {
        create_waf(directives, None, 4096, 4096, 0, &PluginConfig::default()).unwrap()
    }

    fn rules(engine: &ModSecurity) -> impl Iterator<Item = &CompiledRule> {
        Phase::ALL
            .into_iter()
            .flat_map(|phase| engine.ruleset().rules_for_phase(phase))
    }

    #[test]
    fn a_loaded_rule_set_has_compiled_every_crs_pattern() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let waf = load(CRS);
        // Long enough for the engine to search it with every CRS pattern.
        let value = "x".repeat(1024);
        let run = |rule: &CompiledRule| {
            allocated(|| {
                rule.operator.execute(&value);
            })
        };
        let patterns: Vec<_> = rules(&waf.engine)
            .filter(|rule| rule.operator.name() == "rx")
            .collect();
        assert!(patterns.len() > 300, "{}", patterns.len());
        let cold = patterns.iter().filter(|rule| run(rule) > run(rule)).count();
        assert_eq!(cold, 0, "of {} patterns", patterns.len());
    }

    #[test]
    fn a_pattern_that_cannot_be_compiled_does_not_stop_the_load() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let waf = load(TOO_LARGE);
        let mut tx = waf.engine.new_transaction();
        tx.process_uri("/?q=attack", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        let blocked_by = tx.intervention().and_then(|i| i.rule_ids.first().cloned());
        assert_eq!(blocked_by.as_deref(), Some("2"));
        let fresh = ModSecurity::from_string(TOO_LARGE).unwrap();
        assert_eq!(
            compile_patterns(rules(&fresh)),
            WarmUp {
                patterns: 2,
                cold: 1
            }
        );
    }

    struct Panics;
    impl Operator for Panics {
        fn execute(&self, _: &str) -> OperatorResult {
            panic!("a pattern the engine cannot handle")
        }
        fn name(&self) -> &'static str {
            "rx"
        }
    }

    #[test]
    fn a_panic_leaves_one_pattern_cold_and_the_others_compiled() {
        let engine = ModSecurity::from_string(
            r#"SecRule ARGS "@rx one" "id:1,phase:1,pass"
SecRule ARGS "@rx two" "id:2,phase:1,pass""#,
        )
        .unwrap();
        let mut rules: Vec<_> = rules(&engine).cloned().collect();
        let last = Arc::clone(&rules[1].operator);
        rules[0].operator = Arc::new(Panics);
        assert_eq!(
            compile_patterns(&rules),
            WarmUp {
                patterns: 2,
                cold: 1
            }
        );
        let run = || {
            allocated(|| {
                last.execute("one or two");
            })
        };
        assert_eq!(run(), run());
    }

    #[test]
    fn patterns_only_a_request_can_complete_are_reported() {
        let engine = ModSecurity::from_string(
            r#"SecRule ARGS "@rx ^%{TX.name}$" "id:1,phase:1,pass"
SecRule ARGS "@rx (?:<{1000}){1000}" "id:2,phase:1,pass"
SecRule ARGS "@rx <{2000}" "id:3,phase:1,pass"
SecRule ARGS "@streq x" "id:4,phase:1,pass""#,
        )
        .unwrap();
        assert_eq!(
            compile_patterns(rules(&engine)),
            WarmUp {
                patterns: 3,
                cold: 2
            }
        );
    }
}
