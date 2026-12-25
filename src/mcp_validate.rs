//! Strict MCP parameter and `signals` key validation before any store mutation.

use crate::velum::json::JsonValue;
use crate::velum::mcp::{ErrorClass, ToolResult};

use super::mcp_groups::tool_metas;

/// Valid keys accepted inside `EpisodeSignals` input objects.
pub(crate) const KNOWN_SIGNAL_KEYS: &[&str] = &[
    "gen1_pass",
    "gen2_pass",
    "attempts",
    "halt_escalate",
    "seam_defects",
    "tests_executed",
    "tests_passed",
    "tests_failed",
    "tests_skipped",
    "denominator_honest",
    "causal_fix_verified",
    "mutation_killed",
    "mutation_survived",
    "mutation_kill_rate",
    "tests_cannot_fail",
    "suppressions_added",
    "warning_delta",
    "critic_confirmed_p0",
    "critic_confirmed_p1",
    "critic_confirmed_p2",
    "critic_precision",
    "god_node_growth",
    "modularity_violations",
    "tokens_in",
    "tokens_out",
    "prefill_to_decode",
    "new_tests_written",
    "redundant_tests_avoided",
];

fn bad(m: impl Into<String>) -> ToolResult {
    ToolResult::err(ErrorClass::InvalidParams, m)
}

fn check_type(tool: &str, key: &str, ty: &str, val: &JsonValue) -> Result<(), ToolResult> {
    if matches!(val, JsonValue::Null) {
        return Ok(());
    }
    let ok = match ty {
        "s" => val.as_str().is_some(),
        "i" => val.as_i64().is_some_and(|n| n >= 0),
        "b" => val.as_bool().is_some(),
        "o" => val.as_object().is_some(),
        "a" => val.as_array().is_some(),
        "[s]" => val
            .as_array()
            .is_some_and(|xs| xs.iter().all(|x| x.as_str().is_some())),
        _ if ty.starts_with("e(") && ty.ends_with(')') => {
            let allowed = &ty[2..ty.len() - 1];
            val.as_str()
                .is_some_and(|s| allowed.split('|').any(|a| a == s))
        }
        _ => true,
    };
    if ok {
        return Ok(());
    }
    let form = match ty {
        "s" => "a string".to_string(),
        "i" => "a non-negative integer".to_string(),
        "b" => "a boolean (true or false)".to_string(),
        "o" => "a JSON object".to_string(),
        "a" => "a JSON array".to_string(),
        "[s]" => "an array of strings".to_string(),
        _ if ty.starts_with("e(") => format!("one of: {}", &ty[2..ty.len() - 1]),
        _ => ty.to_string(),
    };
    Err(bad(format!(
        "invalid parameter '{key}' for {tool}: expected {form}"
    )))
}

/// Reject unknown keys inside a `signals` object so typos fail loudly instead of mutating state.
pub(crate) fn validate_signals_object(v: &JsonValue) -> Result<(), ToolResult> {
    let Some(entries) = v.as_object() else {
        return Err(bad("invalid parameter 'signals': expected a JSON object"));
    };
    for (k, _) in entries {
        if !KNOWN_SIGNAL_KEYS.contains(&k.as_str()) {
            return Err(bad(format!(
                "unknown key '{k}' in 'signals'; allowed keys: {}",
                KNOWN_SIGNAL_KEYS.join(", ")
            )));
        }
    }
    Ok(())
}

/// Validate that `args` is an object whose keys and value types match the tool's schema.
pub(super) fn validate_args(tool: &str, args: &JsonValue) -> Result<(), ToolResult> {
    let Some(meta) = tool_metas().into_iter().find(|m| m.name == tool) else {
        return Ok(());
    };
    let entries = args
        .as_object()
        .ok_or_else(|| bad(format!("{tool}: arguments must be a JSON object")))?;
    let mut spec: Vec<(&str, &str, bool)> = Vec::new();
    for field in meta.dsl.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let head = field.split_once('=').map_or(field, |(h, _)| h).trim();
        let Some((raw_k, ty)) = head.split_once(':') else {
            continue;
        };
        let (k, req) = match raw_k.strip_prefix('*') {
            Some(k) => (k, true),
            None => (raw_k, false),
        };
        spec.push((k, ty, req));
    }
    let valid_names: Vec<&str> = spec.iter().map(|(k, _, _)| *k).collect();
    for (k, v) in entries {
        if let Some(uni_ty) = match k.as_str() {
            "project_root" => Some("s"),
            "allow_home_root" | "verbose" => Some("b"),
            "max_bytes" => Some("i"),
            _ => None,
        } {
            check_type(tool, k, uni_ty, v)?;
            continue;
        }
        let Some(&(_, ty, _)) = spec.iter().find(|(sk, _, _)| sk == &k.as_str()) else {
            return Err(bad(format!(
                "unknown parameter '{k}' for {tool}; expected one of: {}",
                valid_names.join(", ")
            )));
        };
        check_type(tool, k, ty, v)?;
    }
    for (k, _, req) in &spec {
        if *req && args.get(k).is_none_or(|v| matches!(v, JsonValue::Null)) {
            return Err(bad(format!("missing required parameter '{k}' for {tool}")));
        }
    }
    if tool == "praxis_ingest" {
        if let Some(sig) = args
            .get("signals")
            .filter(|v| !matches!(v, JsonValue::Null))
        {
            validate_signals_object(sig)?;
        }
        if let Some(ep) = args
            .get("episode")
            .filter(|v| !matches!(v, JsonValue::Null))
        {
            if let Some(sig) = ep.get("signals").filter(|v| !matches!(v, JsonValue::Null)) {
                validate_signals_object(sig)?;
            }
        }
    }
    Ok(())
}

/// True when `raw` looks like a file path rather than inline test runner output.
pub(crate) fn looks_like_log_path(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() || t.contains('\n') || t.contains('\r') {
        return false;
    }
    let has_sep = t.contains('/') || t.contains('\\');
    let win_drive =
        t.len() >= 2 && t.as_bytes()[0].is_ascii_alphabetic() && t.as_bytes()[1] == b':';
    if has_sep || win_drive || t.starts_with('.') {
        return true;
    }
    // A single whitespace-free token (e.g. `missing.log` or `nonexistent`) is a filename, not log output.
    !t.contains(char::is_whitespace)
}
